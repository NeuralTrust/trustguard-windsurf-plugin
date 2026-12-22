package main

// Hook installer: the install and uninstall subcommands.
//
// They wire the TrustGuard bootstraps into the agent hosts' config files, the
// job scripts/install-hooks.py used to do. Living in the binary means the
// installer needs nothing the OS does not ship: no Python, no make, no jq. The
// binary is stdlib-only, cross-compiled for every supported platform and
// checksum-pinned by the bootstraps, so the same code merges the configs on
// macOS, Linux and Windows.
//
//	Cascade      ~/.codeium/windsurf/hooks.json
//	             {"hooks": {"pre_run_command": [{"command": ..., ...}]}}
//
//	Devin Local  ~/.config/devin/config.json   (user level)
//	             .devin/hooks.v1.json          (project level, --project DIR)
//	             {"hooks": {"PreToolUse": [{"matcher": "",
//	                                        "hooks": [{"type": "command", ...}]}]}}
//
// Either file may already hold other hooks (the developer's own, or another
// vendor's) and unrelated keys, so the merge is non-destructive: only entries
// that point at a TrustGuard bootstrap are added, replaced or removed, every
// other entry and key keeps its value and its position. Re-running install
// rewrites nothing when nothing changed, which keeps MDM re-application cheap.
//
// A file that is not valid JSON, or whose shape is not the one expected, is
// never rewritten: every target is read and validated before any is written,
// and the installer exits 3 naming the file.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// hookMarker identifies a TrustGuard hook entry: every command we write
	// points at trustguard-hook.sh or trustguard-hook.ps1.
	hookMarker         = "trustguard-hook"
	hookTimeoutSeconds = 30
	bootstrapSh        = "trustguard-hook.sh"
	bootstrapPs1       = "trustguard-hook.ps1"
)

// Installer exit codes. MDM scripts can tell a broken user config (3), which
// needs a human, from a transient failure (1) worth retrying.
const (
	exitInstallOK        = 0
	exitInstallFailed    = 1 // I/O error, missing bootstrap, unknown home dir
	exitInstallUsage     = 2 // invalid command line
	exitInstallBadConfig = 3 // an existing config is malformed; left untouched
)

// cascadeEvents lists the Cascade events and whether Cascade shows the hook's
// stdout. post_cascade_response is asynchronous and does not support
// show_output, so it carries none.
var cascadeEvents = []struct {
	name       string
	showOutput *bool
}{
	{"pre_user_prompt", boolPtr(true)},
	{"pre_run_command", boolPtr(true)},
	{"pre_mcp_tool_use", boolPtr(true)},
	{"post_mcp_tool_use", boolPtr(true)},
	{"pre_write_code", boolPtr(true)},
	{"pre_read_code", boolPtr(true)},
	{"post_cascade_response", nil},
}

// devinEvents lists the Devin Local events. Each gets one entry with an empty
// matcher, which matches every tool: the binary routes a call to the right
// check from its tool_name (devinToolCategories in hook_devin.go), so coverage
// does not depend on a regex in a config file staying in sync with the tool
// names Devin ships. Stop evaluates the assistant response, read from
// last_assistant_message.
var devinEvents = []string{"UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"}

// installerGOOS selects the per-platform hook command. A variable so tests can
// exercise the Windows selection on any OS.
var installerGOOS = runtime.GOOS

func boolPtr(b bool) *bool { return &b }

type installerOptions struct {
	action        string // install | uninstall
	host          string // devin | cascade | both
	hooksDir      string
	from          string
	cascadeConfig string
	devinConfig   string
	project       string
	binDir        string
	installBinary bool
	purge         bool
	quiet         bool
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// configError reports an existing config the installer refuses to rewrite.
type configError struct{ path, msg string }

func (e *configError) Error() string {
	return fmt.Sprintf("%s: %s; the file was left untouched, fix or move it and re-run", e.path, e.msg)
}

// runInstaller runs `install` or `uninstall` and returns the process exit code.
// It never prompts: everything comes from the arguments and the environment.
func runInstaller(action string, args []string, stdout, stderr io.Writer) int {
	opts, help, err := parseInstallerArgs(action, args)
	if help {
		fmt.Fprint(stdout, installerUsage)
		return exitInstallOK
	}
	if err != nil {
		fmt.Fprintf(stderr, "trustguard-windsurf %s: %v\n\n%s", action, err, installerUsage)
		return exitInstallUsage
	}
	if err := resolveInstallerDefaults(&opts); err != nil {
		fmt.Fprintf(stderr, "trustguard-windsurf %s: %v\n", action, err)
		return exitInstallFailed
	}

	if opts.host == "both" {
		fmt.Fprintln(stderr, "warning: Devin Local reads the Cascade hooks.json too, so wiring both "+
			"hosts evaluates every event twice on a Devin Local machine")
	}
	if opts.project != "" && opts.host == "cascade" {
		fmt.Fprintln(stderr, "warning: --project only applies to Devin Local; ignored with --host cascade")
	}

	var lines []string
	if action == "install" {
		lines, err = install(opts)
	} else {
		lines, err = uninstall(opts, stderr)
	}
	if !opts.quiet {
		for _, l := range lines {
			fmt.Fprintln(stdout, l)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "trustguard-windsurf %s: %v\n", action, err)
		var ce *configError
		if errors.As(err, &ce) {
			return exitInstallBadConfig
		}
		return exitInstallFailed
	}
	return exitInstallOK
}

const installerUsage = `Usage:
  trustguard-windsurf install   [HOOKS_DIR [CASCADE_JSON]] [options]
  trustguard-windsurf uninstall [CASCADE_JSON] [options]

Wires the TrustGuard hook bootstraps into the agent hosts' configs, keeping
every hook and key that is not TrustGuard's. Safe to re-run: install replaces
only TrustGuard entries, uninstall removes only those and drops events left
empty. Never prompts.

Devin Local loads its own config AND the Cascade hooks.json, so wiring both
on a Devin Local machine evaluates every event twice: the default host is
devin; cascade is for machines still on the Cascade agent, and both only for
a mixed fleet that accepts the duplicate evaluation.

Options:
  --host devin|cascade|both  which host to wire (default: devin)
  --hooks-dir DIR            where the bootstraps live; hook commands use its
                             absolute path (default: ~/.trustguard/windsurf-hooks)
  --from DIR                 install: copy trustguard-hook.sh/.ps1 from DIR
                             into --hooks-dir first
  --cascade-config PATH      Cascade hooks.json (default: ~/.codeium/windsurf/hooks.json)
  --devin-config PATH        Devin user config (default: ~/.config/devin/config.json)
  --project DIR              also wire DIR/.devin/hooks.v1.json (Devin Local)
  --install-binary           install: copy this binary to the bin dir as
                             trustguard-windsurf, which the bootstraps run first
  --purge                    uninstall: also delete the bootstraps from
                             --hooks-dir and the trustguard-windsurf binaries
                             from the bin dir
  --bin-dir DIR              bin dir (default: $TRUSTGUARD_WINDSURF_BIN_DIR or
                             ~/.trustguard/bin)
  -q, --quiet                print errors and warnings only

Exit codes:
  0  done (also when there was nothing to change)
  1  failed (I/O error, missing bootstrap, ...)
  2  invalid command line
  3  an existing config is not valid JSON or not in the expected shape;
     nothing was written
`

func parseInstallerArgs(action string, args []string) (installerOptions, bool, error) {
	o := installerOptions{action: action, host: "devin"}
	valueFlags := map[string]*string{
		"--host":           &o.host,
		"--hooks-dir":      &o.hooksDir,
		"--from":           &o.from,
		"--cascade-config": &o.cascadeConfig,
		"--devin-config":   &o.devinConfig,
		"--project":        &o.project,
		"--bin-dir":        &o.binDir,
	}
	boolFlags := map[string]*bool{
		"--install-binary": &o.installBinary,
		"--purge":          &o.purge,
		"--quiet":          &o.quiet,
		"-q":               &o.quiet,
	}
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			positional = append(positional, args[i+1:]...)
			i = len(args)
			continue
		case a == "-h" || a == "--help" || a == "help":
			return o, true, nil
		case !strings.HasPrefix(a, "-") || a == "-":
			positional = append(positional, a)
			continue
		}
		name, value, hasValue := strings.Cut(a, "=")
		if p, ok := valueFlags[name]; ok {
			if !hasValue {
				if i+1 >= len(args) {
					return o, false, usageError{name + " needs a value"}
				}
				i++
				value = args[i]
			}
			if value == "" {
				return o, false, usageError{name + " needs a non-empty value"}
			}
			*p = value
			continue
		}
		if p, ok := boolFlags[name]; ok {
			if hasValue {
				return o, false, usageError{name + " takes no value"}
			}
			*p = true
			continue
		}
		return o, false, usageError{"unknown option " + name}
	}

	switch o.host {
	case "devin", "cascade", "both":
	default:
		return o, false, usageError{fmt.Sprintf("--host must be devin, cascade or both, not %q", o.host)}
	}

	// Positional forms kept from install-hooks.py:
	//   install HOOKS_DIR [CASCADE_JSON]    uninstall [CASCADE_JSON]
	setPositional := func(dst *string, flag, value string) error {
		if *dst != "" {
			return usageError{fmt.Sprintf("%s given both as an argument and as %s", value, flag)}
		}
		*dst = value
		return nil
	}
	if action == "install" {
		if o.purge {
			return o, false, usageError{"--purge only applies to uninstall"}
		}
		if len(positional) > 2 {
			return o, false, usageError{"too many arguments"}
		}
		if len(positional) > 0 {
			if err := setPositional(&o.hooksDir, "--hooks-dir", positional[0]); err != nil {
				return o, false, err
			}
		}
		if len(positional) > 1 {
			if err := setPositional(&o.cascadeConfig, "--cascade-config", positional[1]); err != nil {
				return o, false, err
			}
		}
	} else {
		if o.from != "" || o.installBinary {
			return o, false, usageError{"--from and --install-binary only apply to install"}
		}
		if len(positional) > 1 {
			return o, false, usageError{"too many arguments"}
		}
		if len(positional) == 1 {
			if err := setPositional(&o.cascadeConfig, "--cascade-config", positional[0]); err != nil {
				return o, false, err
			}
		}
	}
	return o, false, nil
}

func resolveInstallerDefaults(o *installerOptions) error {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return fmt.Errorf("cannot determine the home directory: %v", err)
	}
	defaults := []struct {
		dst  *string
		def  string
		keep bool
	}{
		{&o.hooksDir, filepath.Join(home, ".trustguard", "windsurf-hooks"), true},
		{&o.cascadeConfig, filepath.Join(home, ".codeium", "windsurf", "hooks.json"), true},
		{&o.devinConfig, filepath.Join(home, ".config", "devin", "config.json"), true},
		{&o.binDir, defaultBinDir(home), true},
		{&o.from, "", o.from != ""},
		{&o.project, "", o.project != ""},
	}
	for _, d := range defaults {
		if *d.dst == "" {
			*d.dst = d.def
		}
		if *d.dst == "" {
			continue
		}
		abs, err := filepath.Abs(expandHome(*d.dst, home))
		if err != nil {
			return err
		}
		*d.dst = abs
	}
	return nil
}

func defaultBinDir(home string) string {
	if d := os.Getenv("TRUSTGUARD_WINDSURF_BIN_DIR"); d != "" {
		return d
	}
	return filepath.Join(home, ".trustguard", "bin")
}

func expandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(home, p[2:])
	}
	return p
}

// --- install / uninstall ------------------------------------------------------

type configTarget struct {
	path       string
	label      string // shown to the user
	standalone bool   // the file itself is the hooks object (.devin/hooks.v1.json)
	cascade    bool
}

func targets(o installerOptions) []configTarget {
	var ts []configTarget
	if o.host == "cascade" || o.host == "both" {
		ts = append(ts, configTarget{path: o.cascadeConfig, label: "Cascade", cascade: true})
	}
	if o.host == "devin" || o.host == "both" {
		ts = append(ts, configTarget{path: o.devinConfig, label: "Devin Local"})
		if o.project != "" {
			ts = append(ts, configTarget{
				path:       filepath.Join(o.project, ".devin", "hooks.v1.json"),
				label:      "Devin Local, project",
				standalone: true,
			})
		}
	}
	return ts
}

// plannedWrite is a config change computed and validated before any write.
type plannedWrite struct {
	path    string // symlinks resolved, so a linked dotfile stays a link
	shown   string
	label   string
	data    []byte
	changed bool
}

func install(o installerOptions) ([]string, error) {
	source := o.hooksDir
	if o.from != "" {
		source = o.from
	}
	if err := checkBootstraps(source); err != nil {
		return nil, err
	}

	entries := hookEntries(o.hooksDir)
	var plan []plannedWrite
	for _, t := range targets(o) {
		p, err := planInstall(t, entries)
		if err != nil {
			return nil, err
		}
		plan = append(plan, p)
	}

	var lines []string
	if o.from != "" {
		copied, err := copyBootstraps(o.from, o.hooksDir)
		if err != nil {
			return lines, err
		}
		lines = append(lines, copied...)
	}
	if o.installBinary {
		line, err := installSelf(o.binDir)
		if err != nil {
			return lines, err
		}
		lines = append(lines, line)
	}
	for _, p := range plan {
		if !p.changed {
			lines = append(lines, fmt.Sprintf("unchanged %s (%s)", p.shown, p.label))
			continue
		}
		if err := writeFileAtomic(p.path, p.data, 0o644, false); err != nil {
			return lines, err
		}
		lines = append(lines, fmt.Sprintf("wrote %s (%s)", p.shown, p.label))
	}
	return lines, nil
}

func uninstall(o installerOptions, stderr io.Writer) ([]string, error) {
	var plan []plannedWrite
	for _, t := range targets(o) {
		p, ok, err := planUninstall(t)
		if err != nil {
			return nil, err
		}
		if ok {
			plan = append(plan, p)
		}
	}
	var lines []string
	for _, p := range plan {
		if !p.changed {
			lines = append(lines, fmt.Sprintf("no TrustGuard entries in %s (%s)", p.shown, p.label))
			continue
		}
		if err := writeFileAtomic(p.path, p.data, 0o644, false); err != nil {
			return lines, err
		}
		lines = append(lines, fmt.Sprintf("removed TrustGuard entries from %s (%s)", p.shown, p.label))
	}
	if o.purge {
		removed, err := purgeFiles(o.hooksDir, o.binDir, stderr)
		lines = append(lines, removed...)
		if err != nil {
			return lines, err
		}
	}
	return lines, nil
}

// --- hook entries ---------------------------------------------------------

type hookCommands struct {
	posix      string
	powershell string
}

type cascadeEntry struct {
	Command    string `json:"command"`
	PowerShell string `json:"powershell"`
	ShowOutput *bool  `json:"show_output,omitempty"`
}

type devinHook struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

type devinEntry struct {
	Matcher string      `json:"matcher"`
	Hooks   []devinHook `json:"hooks"`
}

// hookEntries builds the commands from the absolute hooks dir: both hosts run
// hooks from the workspace root, so a relative path would break.
func hookEntries(hooksDir string) hookCommands {
	return hookCommands{
		posix:      fmt.Sprintf(`bash "%s"`, filepath.Join(hooksDir, bootstrapSh)),
		powershell: fmt.Sprintf(`powershell -NoProfile -ExecutionPolicy Bypass -File "%s"`, filepath.Join(hooksDir, bootstrapPs1)),
	}
}

// devinCommand picks the bootstrap for this platform: Devin runs the command
// through the platform shell, so the config is written for the OS it is
// installed on. Cascade entries carry both and Cascade picks.
func (c hookCommands) devinCommand() string {
	if installerGOOS == "windows" {
		return c.powershell
	}
	return c.posix
}

func checkBootstraps(dir string) error {
	name := bootstrapSh
	if installerGOOS == "windows" {
		name = bootstrapPs1
	}
	path := filepath.Join(dir, name)
	if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("missing %s: point --hooks-dir (or --from) at the directory holding the TrustGuard bootstraps", path)
	}
	return nil
}

// --- planning -------------------------------------------------------------

func planInstall(t configTarget, cmds hookCommands) (plannedWrite, error) {
	doc, original, p, err := loadTarget(t)
	if err != nil {
		return p, err
	}
	hooks, err := hooksObject(t, doc)
	if err != nil {
		return p, err
	}
	if t.cascade {
		for _, ev := range cascadeEvents {
			entry := mustMarshal(cascadeEntry{Command: cmds.posix, PowerShell: cmds.powershell, ShowOutput: ev.showOutput})
			if err := replaceEntries(t, hooks, ev.name, entry); err != nil {
				return p, err
			}
		}
	} else {
		entry := mustMarshal(devinEntry{
			Matcher: "",
			Hooks:   []devinHook{{Type: "command", Command: cmds.devinCommand(), Timeout: hookTimeoutSeconds}},
		})
		for _, ev := range devinEvents {
			if err := replaceEntries(t, hooks, ev, entry); err != nil {
				return p, err
			}
		}
	}
	if !t.standalone {
		doc.set("hooks", hooks.encode())
	}
	p.data = render(doc)
	p.changed = original == nil || !sameJSON(original, p.data)
	return p, nil
}

// planUninstall reports ok=false when the file does not exist.
func planUninstall(t configTarget) (plannedWrite, bool, error) {
	doc, original, p, err := loadTarget(t)
	if err != nil {
		return p, true, err
	}
	if original == nil {
		return p, false, nil
	}
	hooks, err := hooksObject(t, doc)
	if err != nil {
		return p, true, err
	}
	removedAny := false
	for _, event := range append([]string(nil), hooks.keys...) {
		var entries []json.RawMessage
		if json.Unmarshal(hooks.vals[event], &entries) != nil {
			continue // not an event list we know; not ours to touch
		}
		kept, removed := withoutTrustGuard(entries)
		if !removed {
			continue
		}
		removedAny = true
		if len(kept) == 0 {
			hooks.remove(event)
		} else {
			hooks.set(event, encodeArray(kept))
		}
	}
	if !removedAny {
		return p, true, nil
	}
	if !t.standalone {
		doc.set("hooks", hooks.encode())
	}
	p.data = render(doc)
	p.changed = true
	return p, true, nil
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// loadTarget reads and parses a target. original is nil when the file does
// not exist; an empty file counts as {}.
func loadTarget(t configTarget) (*jsonObject, []byte, plannedWrite, error) {
	p := plannedWrite{path: t.path, shown: t.path, label: t.label}
	if resolved, err := filepath.EvalSymlinks(t.path); err == nil {
		p.path = resolved
	}
	data, err := os.ReadFile(p.path)
	if errors.Is(err, fs.ErrNotExist) {
		return newJSONObject(), nil, p, nil
	}
	if err != nil {
		return nil, nil, p, fmt.Errorf("read %s: %w", t.path, err)
	}
	// PowerShell 5.1 writes UTF-8 with a BOM; accept it, write without.
	body := bytes.TrimPrefix(data, utf8BOM)
	if len(bytes.TrimSpace(body)) == 0 {
		return newJSONObject(), data, p, nil
	}
	if !json.Valid(body) {
		var v any
		detail := "invalid JSON"
		if err := json.Unmarshal(body, &v); err != nil {
			detail = "invalid JSON (" + err.Error() + ")"
		}
		return nil, nil, p, &configError{t.path, detail}
	}
	doc, err := decodeObject(body)
	if err != nil {
		return nil, nil, p, &configError{t.path, "expected a JSON object at the top level"}
	}
	return doc, data, p, nil
}

// hooksObject returns the object holding the events: the "hooks" key of a
// config file, or the whole document of a standalone hooks.v1.json.
func hooksObject(t configTarget, doc *jsonObject) (*jsonObject, error) {
	if t.standalone {
		return doc, nil
	}
	raw, ok := doc.get("hooks")
	if !ok {
		return newJSONObject(), nil
	}
	hooks, err := decodeObject(raw)
	if err != nil {
		return nil, &configError{t.path, `"hooks" must be a JSON object`}
	}
	return hooks, nil
}

// replaceEntries drops the TrustGuard entries of one event and appends entry.
func replaceEntries(t configTarget, hooks *jsonObject, event string, entry json.RawMessage) error {
	var entries []json.RawMessage
	if raw, ok := hooks.get(event); ok {
		if err := json.Unmarshal(raw, &entries); err != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			where := "hooks." + event
			if t.standalone {
				where = event
			}
			return &configError{t.path, fmt.Sprintf("%q must be a JSON array of hook entries", where)}
		}
	}
	kept, _ := withoutTrustGuard(entries)
	hooks.set(event, encodeArray(append(kept, entry)))
	return nil
}

// withoutTrustGuard drops TrustGuard entries. In a Devin matcher group that
// also holds someone else's hooks, only the TrustGuard hooks are dropped and
// the group stays.
func withoutTrustGuard(entries []json.RawMessage) ([]json.RawMessage, bool) {
	marker := []byte(hookMarker)
	kept := make([]json.RawMessage, 0, len(entries))
	removed := false
	for _, e := range entries {
		if !bytes.Contains(e, marker) {
			kept = append(kept, e)
			continue
		}
		removed = true
		if group, err := decodeObject(e); err == nil {
			if inner, ok := group.get("hooks"); ok {
				var items []json.RawMessage
				if json.Unmarshal(inner, &items) == nil {
					var rest []json.RawMessage
					for _, it := range items {
						if !bytes.Contains(it, marker) {
							rest = append(rest, it)
						}
					}
					if len(rest) > 0 && len(rest) < len(items) {
						group.set("hooks", encodeArray(rest))
						kept = append(kept, group.encode())
					}
				}
			}
		}
	}
	return kept, removed
}

// --- files ----------------------------------------------------------------

func copyBootstraps(from, hooksDir string) ([]string, error) {
	if sameDir(from, hooksDir) {
		return nil, nil
	}
	var lines []string
	for _, b := range []struct {
		name string
		mode os.FileMode
	}{{bootstrapSh, 0o755}, {bootstrapPs1, 0o644}} {
		src := filepath.Join(from, b.name)
		data, err := os.ReadFile(src)
		if err != nil {
			return lines, fmt.Errorf("read bootstrap: %w", err)
		}
		dst := filepath.Join(hooksDir, b.name)
		if current, err := os.ReadFile(dst); err == nil && bytes.Equal(current, data) {
			if err := os.Chmod(dst, b.mode); err != nil {
				return lines, err
			}
			continue
		}
		if err := writeFileAtomic(dst, data, b.mode, true); err != nil {
			return lines, err
		}
		lines = append(lines, "installed "+dst)
	}
	return lines, nil
}

func binaryName() string {
	if runtime.GOOS == "windows" {
		return "trustguard-windsurf.exe"
	}
	return "trustguard-windsurf"
}

// installSelf copies the running binary to the stable path the bootstraps try
// first, so an MDM that ships the binary does not wait for the first-event
// download.
func installSelf(binDir string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate this binary: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	target := filepath.Join(binDir, binaryName())
	if sameFile(exe, target) {
		return "binary already at " + target, nil
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return "", fmt.Errorf("read this binary: %w", err)
	}
	if current, err := os.ReadFile(target); err == nil && bytes.Equal(current, data) {
		return "binary already at " + target, nil
	}
	if err := writeFileAtomic(target, data, 0o755, true); err != nil {
		return "", err
	}
	return "installed " + target, nil
}

// purgeFiles removes what install put on disk. It only deletes files named
// like ours: the bin dir is shared with other TrustGuard integrations.
func purgeFiles(hooksDir, binDir string, stderr io.Writer) ([]string, error) {
	var lines []string
	var errs []error
	remove := func(path string) {
		err := os.RemoveAll(path)
		if err != nil {
			errs = append(errs, err)
			return
		}
		lines = append(lines, "deleted "+path)
	}
	for _, name := range []string{bootstrapSh, bootstrapPs1} {
		if p := filepath.Join(hooksDir, name); exists(p) {
			remove(p)
		}
	}
	if entries, err := os.ReadDir(hooksDir); err == nil && len(entries) == 0 {
		_ = os.Remove(hooksDir)
	}

	self, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	var matches []string
	for _, pattern := range []string{"trustguard-windsurf", "trustguard-windsurf.exe", "trustguard-windsurf-*", "install-windsurf-*.lock"} {
		m, _ := filepath.Glob(filepath.Join(binDir, pattern))
		matches = append(matches, m...)
	}
	for _, p := range matches {
		if runtime.GOOS == "windows" && sameFile(self, p) {
			// Windows cannot delete a running executable; the PowerShell
			// bootstrap deletes it once this process has exited.
			fmt.Fprintf(stderr, "note: left %s in place: Windows cannot delete a running executable (trustguard-hook.ps1 -Uninstall -Purge removes it after this command exits)\n", p)
			continue
		}
		remove(p)
	}
	return lines, errors.Join(errs...)
}

// writeFileAtomic replaces path through a temp file in the same directory, so
// a crash or a full disk never leaves a half-written config. An existing
// file keeps its permissions unless forceMode is set.
func writeFileAtomic(path string, data []byte, mode os.FileMode, forceMode bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if st, err := os.Stat(path); err == nil && !forceMode {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		return fail(err)
	}
	if err := os.Chmod(name, mode); err != nil {
		return fail(err)
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func sameFile(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func sameDir(a, b string) bool {
	return filepath.Clean(a) == filepath.Clean(b) || sameFile(a, b)
}

// --- order-preserving JSON ------------------------------------------------

// jsonObject is a JSON object that keeps its keys in document order and its
// values verbatim, so the merge only moves what it has to: map[string]any
// would sort the user's keys and re-encode their values.
type jsonObject struct {
	keys []string
	vals map[string]json.RawMessage
}

func newJSONObject() *jsonObject { return &jsonObject{vals: map[string]json.RawMessage{}} }

func (o *jsonObject) get(k string) (json.RawMessage, bool) {
	v, ok := o.vals[k]
	return v, ok
}

func (o *jsonObject) set(k string, v json.RawMessage) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

func (o *jsonObject) remove(k string) {
	if _, ok := o.vals[k]; !ok {
		return
	}
	delete(o.vals, k)
	for i, key := range o.keys {
		if key == k {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			break
		}
	}
}

func (o *jsonObject) encode() json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(mustMarshal(k))
		b.WriteByte(':')
		b.Write(o.vals[k])
	}
	b.WriteByte('}')
	return b.Bytes()
}

var errNotObject = errors.New("not a JSON object")

// decodeObject parses one JSON object. The input must already be valid JSON.
func decodeObject(data []byte) (*jsonObject, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if d, ok := tok.(json.Delim); err != nil || !ok || d != '{' {
		return nil, errNotObject
	}
	obj := newJSONObject()
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kt.(string)
		if !ok {
			return nil, errNotObject
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		obj.set(key, raw)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return obj, nil
}

func encodeArray(items []json.RawMessage) json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, it := range items {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(it)
	}
	b.WriteByte(']')
	return b.Bytes()
}

// mustMarshal encodes without HTML escaping, so "&&" in a command stays "&&".
func mustMarshal(v any) json.RawMessage {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

// render pretty-prints with two-space indent and a trailing newline, like
// install-hooks.py did. Indent re-flows whitespace but never escapes.
func render(doc *jsonObject) []byte {
	var out bytes.Buffer
	if err := json.Indent(&out, doc.encode(), "", "  "); err != nil {
		panic(err) // every value came from valid JSON
	}
	out.WriteByte('\n')
	return out.Bytes()
}

func sameJSON(a, b []byte) bool {
	var ca, cb bytes.Buffer
	if json.Compact(&ca, bytes.TrimPrefix(a, utf8BOM)) != nil || json.Compact(&cb, b) != nil {
		return false
	}
	return bytes.Equal(ca.Bytes(), cb.Bytes())
}
