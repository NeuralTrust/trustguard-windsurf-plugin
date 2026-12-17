package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// installEnv is a fake home with the repo bootstraps copied into a hooks dir.
type installEnv struct {
	t        *testing.T
	home     string
	hooksDir string
	cascade  string
	devin    string
}

func newInstallEnv(t *testing.T) *installEnv {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TRUSTGUARD_WINDSURF_BIN_DIR", "")
	e := &installEnv{
		t:        t,
		home:     home,
		hooksDir: filepath.Join(home, ".trustguard", "windsurf-hooks"),
		cascade:  filepath.Join(home, ".codeium", "windsurf", "hooks.json"),
		devin:    filepath.Join(home, ".config", "devin", "config.json"),
	}
	for _, name := range []string{bootstrapSh, bootstrapPs1} {
		data, err := os.ReadFile(filepath.Join("..", "hooks", name))
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(e.hooksDir, name), string(data))
	}
	return e
}

// run invokes the installer with the default paths of the fake home.
func (e *installEnv) run(action string, args ...string) (int, string, string) {
	e.t.Helper()
	var stdout, stderr bytes.Buffer
	code := runInstaller(action, args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func (e *installEnv) mustRun(action string, args ...string) string {
	e.t.Helper()
	code, out, errOut := e.run(action, args...)
	if code != 0 {
		e.t.Fatalf("%s %v: exit %d\nstdout: %s\nstderr: %s", action, args, code, out, errOut)
	}
	return out
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(readTestFile(t, path)), &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc
}

func hooksOf(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	hooks, ok := doc["hooks"].(map[string]any)
	if !ok {
		t.Fatalf("no hooks object in %v", doc)
	}
	return hooks
}

func list(t *testing.T, v any) []any {
	t.Helper()
	l, ok := v.([]any)
	if !ok {
		t.Fatalf("expected a list, got %T %v", v, v)
	}
	return l
}

// devinCommands returns the commands of every hook of one Devin event.
func devinCommands(t *testing.T, hooks map[string]any, event string) []string {
	t.Helper()
	var out []string
	for _, group := range list(t, hooks[event]) {
		for _, h := range list(t, group.(map[string]any)["hooks"]) {
			out = append(out, h.(map[string]any)["command"].(string))
		}
	}
	return out
}

func countTrustGuard(cmds []string) int {
	n := 0
	for _, c := range cmds {
		if strings.Contains(c, hookMarker) {
			n++
		}
	}
	return n
}

func exists2(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestInstallDevinIsTheDefault(t *testing.T) {
	e := newInstallEnv(t)
	out := e.mustRun("install")
	if !strings.Contains(out, "wrote "+e.devin) {
		t.Fatalf("stdout: %s", out)
	}
	if exists2(e.cascade) {
		t.Fatal("the default host must not write the Cascade hooks.json")
	}
	hooks := hooksOf(t, readJSON(t, e.devin))
	if len(hooks) != len(devinEvents) {
		t.Fatalf("want %d events, got %v", len(devinEvents), hooks)
	}
	want := "bash \"" + filepath.Join(e.hooksDir, bootstrapSh) + "\""
	if runtime.GOOS == "windows" {
		want = "powershell -NoProfile -ExecutionPolicy Bypass -File \"" + filepath.Join(e.hooksDir, bootstrapPs1) + "\""
	}
	for _, ev := range devinEvents {
		groups := list(t, hooks[ev])
		if len(groups) != 1 {
			t.Fatalf("%s: want one entry, got %v", ev, groups)
		}
		g := groups[0].(map[string]any)
		if g["matcher"] != "" {
			t.Fatalf("%s: matcher must be empty, got %v", ev, g["matcher"])
		}
		h := list(t, g["hooks"])[0].(map[string]any)
		if h["type"] != "command" || h["command"] != want || h["timeout"] != float64(hookTimeoutSeconds) {
			t.Fatalf("%s: unexpected hook %v (want command %q)", ev, h, want)
		}
	}
}

func TestInstallCascade(t *testing.T) {
	e := newInstallEnv(t)
	_, _, errOut := e.run("install", "--host", "cascade")
	if errOut != "" {
		t.Fatalf("cascade alone must not warn: %s", errOut)
	}
	if exists2(e.devin) {
		t.Fatal("--host cascade must not write the Devin config")
	}
	hooks := hooksOf(t, readJSON(t, e.cascade))
	if len(hooks) != len(cascadeEvents) {
		t.Fatalf("want %d events, got %v", len(cascadeEvents), hooks)
	}
	sh := "bash \"" + filepath.Join(e.hooksDir, bootstrapSh) + "\""
	ps := "powershell -NoProfile -ExecutionPolicy Bypass -File \"" + filepath.Join(e.hooksDir, bootstrapPs1) + "\""
	for _, ev := range cascadeEvents {
		entries := list(t, hooks[ev.name])
		if len(entries) != 1 {
			t.Fatalf("%s: %v", ev.name, entries)
		}
		entry := entries[0].(map[string]any)
		if entry["command"] != sh || entry["powershell"] != ps {
			t.Fatalf("%s: %v", ev.name, entry)
		}
		show, has := entry["show_output"]
		if ev.showOutput == nil && has {
			t.Fatalf("%s must not carry show_output", ev.name)
		}
		if ev.showOutput != nil && show != true {
			t.Fatalf("%s: show_output %v", ev.name, show)
		}
	}
}

func TestInstallBothWarnsAndWritesBoth(t *testing.T) {
	e := newInstallEnv(t)
	code, _, errOut := e.run("install", "--host=both")
	if code != 0 || !strings.Contains(errOut, "evaluates every event twice") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if !exists2(e.cascade) || !exists2(e.devin) {
		t.Fatal("--host both must write both files")
	}
}

func TestInstallPreservesForeignHooksAndKeys(t *testing.T) {
	e := newInstallEnv(t)
	writeTestFile(t, e.devin, `{
  "model": "swe-1",
  "mcpServers": {"github": {"command": "gh-mcp", "args": ["--x"]}},
  "hooks": {
    "SessionStart": [{"matcher": "", "hooks": [{"type": "command", "command": "echo start"}]}],
    "PreToolUse": [{"matcher": "exec", "hooks": [{"type": "command", "command": "audit && log <cmd>"}]}]
  },
  "zeta": true
}`)
	e.mustRun("install")
	raw := readTestFile(t, e.devin)
	doc := readJSON(t, e.devin)
	if doc["model"] != "swe-1" || doc["zeta"] != true || doc["mcpServers"] == nil {
		t.Fatalf("unrelated keys lost: %v", doc)
	}
	hooks := hooksOf(t, doc)
	if got := devinCommands(t, hooks, "SessionStart"); len(got) != 1 || got[0] != "echo start" {
		t.Fatalf("SessionStart: %v", got)
	}
	pre := devinCommands(t, hooks, "PreToolUse")
	if len(pre) != 2 || pre[0] != "audit && log <cmd>" || countTrustGuard(pre) != 1 {
		t.Fatalf("PreToolUse: %v", pre)
	}
	// Key order and characters are kept: no sorting, no HTML escaping.
	if !(strings.Index(raw, "\"model\"") < strings.Index(raw, "\"mcpServers\"") &&
		strings.Index(raw, "\"mcpServers\"") < strings.Index(raw, "\"hooks\"") &&
		strings.Index(raw, "\"hooks\"") < strings.Index(raw, "\"zeta\"")) {
		t.Fatalf("key order changed:\n%s", raw)
	}
	if !strings.Contains(raw, "audit && log <cmd>") {
		t.Fatalf("foreign command re-escaped:\n%s", raw)
	}
}

func TestInstallIsIdempotent(t *testing.T) {
	e := newInstallEnv(t)
	e.mustRun("install", "--host", "both")
	devin1, cascade1 := readTestFile(t, e.devin), readTestFile(t, e.cascade)
	out := e.mustRun("install", "--host", "both")
	if !strings.Contains(out, "unchanged "+e.devin) || !strings.Contains(out, "unchanged "+e.cascade) {
		t.Fatalf("a re-run must not rewrite: %s", out)
	}
	if readTestFile(t, e.devin) != devin1 || readTestFile(t, e.cascade) != cascade1 {
		t.Fatal("a re-run changed the files")
	}
}

func TestInstallReplacesStaleTrustGuardEntries(t *testing.T) {
	e := newInstallEnv(t)
	writeTestFile(t, e.devin, `{"hooks": {"Stop": [
  {"matcher": "", "hooks": [{"type": "command", "command": "bash \"/old/place/trustguard-hook.sh\"", "timeout": 5}]},
  {"matcher": "", "hooks": [{"type": "command", "command": "other-vendor stop"}]}
]}}`)
	e.mustRun("install")
	stop := devinCommands(t, hooksOf(t, readJSON(t, e.devin)), "Stop")
	if len(stop) != 2 || stop[0] != "other-vendor stop" || countTrustGuard(stop) != 1 || strings.Contains(strings.Join(stop, " "), "/old/place") {
		t.Fatalf("Stop: %v", stop)
	}
}

func TestUninstallRemovesOnlyTrustGuard(t *testing.T) {
	e := newInstallEnv(t)
	writeTestFile(t, e.cascade, `{"hooks": {"pre_run_command": [{"command": "my-linter"}]}, "other": 1}`)
	writeTestFile(t, e.devin, `{"theme": "dark", "hooks": {"PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "mine"}]}]}}`)
	e.mustRun("install", "--host", "both")
	out := e.mustRun("uninstall", "--host", "both")
	if !strings.Contains(out, "removed TrustGuard entries from "+e.devin) {
		t.Fatalf("stdout: %s", out)
	}

	cdoc := readJSON(t, e.cascade)
	ch := hooksOf(t, cdoc)
	if cdoc["other"] != float64(1) || len(ch) != 1 || len(list(t, ch["pre_run_command"])) != 1 {
		t.Fatalf("cascade after uninstall: %v", cdoc)
	}
	ddoc := readJSON(t, e.devin)
	dh := hooksOf(t, ddoc)
	if ddoc["theme"] != "dark" || len(dh) != 1 {
		t.Fatalf("events left empty must be dropped, others kept: %v", ddoc)
	}
	if got := devinCommands(t, dh, "PreToolUse"); len(got) != 1 || got[0] != "mine" {
		t.Fatalf("PreToolUse: %v", got)
	}

	// Nothing left of ours: a second uninstall writes nothing.
	before := readTestFile(t, e.devin)
	out = e.mustRun("uninstall", "--host", "both")
	if !strings.Contains(out, "no TrustGuard entries in "+e.devin) || readTestFile(t, e.devin) != before {
		t.Fatalf("second uninstall: %s", out)
	}
}

func TestUninstallMissingFilesIsANoOp(t *testing.T) {
	e := newInstallEnv(t)
	e.mustRun("uninstall", "--host", "both")
	if exists2(e.devin) || exists2(e.cascade) {
		t.Fatal("uninstall must not create configs")
	}
}

func TestUninstallKeepsForeignHooksInASharedMatcherGroup(t *testing.T) {
	e := newInstallEnv(t)
	writeTestFile(t, e.devin, `{"hooks": {"PostToolUse": [{"matcher": "", "hooks": [
  {"type": "command", "command": "bash \"/x/trustguard-hook.sh\""},
  {"type": "command", "command": "vendor-scan"}
]}]}}`)
	e.mustRun("uninstall")
	got := devinCommands(t, hooksOf(t, readJSON(t, e.devin)), "PostToolUse")
	if len(got) != 1 || got[0] != "vendor-scan" {
		t.Fatalf("PostToolUse: %v", got)
	}
}

func TestProjectLevelHooksFile(t *testing.T) {
	e := newInstallEnv(t)
	project := t.TempDir()
	target := filepath.Join(project, ".devin", "hooks.v1.json")
	writeTestFile(t, target, `{"PreToolUse": [{"matcher": "write", "hooks": [{"type": "command", "command": "fmt-check"}]}]}`)
	e.mustRun("install", "--project", project)
	doc := readJSON(t, target)
	if _, nested := doc["hooks"]; nested {
		t.Fatalf("hooks.v1.json is itself the hooks object: %v", doc)
	}
	if len(doc) != len(devinEvents) {
		t.Fatalf("want %d events, got %v", len(devinEvents), doc)
	}
	if got := devinCommands(t, doc, "PreToolUse"); len(got) != 2 || got[0] != "fmt-check" {
		t.Fatalf("PreToolUse: %v", got)
	}
	if !exists2(e.devin) {
		t.Fatal("--project wires the user config too, like install-hooks.py")
	}
	e.mustRun("uninstall", "--project", project)
	doc = readJSON(t, target)
	if len(doc) != 1 || len(devinCommands(t, doc, "PreToolUse")) != 1 {
		t.Fatalf("after uninstall: %v", doc)
	}
}

func TestCustomPathsAndTildeExpansion(t *testing.T) {
	e := newInstallEnv(t)
	e.mustRun("install", "--devin-config", "~/custom/devin.json", "--host", "both", "--cascade-config", "~/custom/cascade.json")
	if !exists2(filepath.Join(e.home, "custom", "devin.json")) || !exists2(filepath.Join(e.home, "custom", "cascade.json")) {
		t.Fatal("custom paths not written")
	}
	if exists2(e.devin) || exists2(e.cascade) {
		t.Fatal("default paths written despite custom ones")
	}
}

func TestPositionalArgumentsLikeInstallHooksPy(t *testing.T) {
	e := newInstallEnv(t)
	alt := filepath.Join(e.home, "alt-hooks.json")
	e.mustRun("install", e.hooksDir, alt, "--host", "cascade")
	if !exists2(alt) {
		t.Fatal("install HOOKS_DIR CASCADE_JSON")
	}
	e.mustRun("uninstall", alt, "--host", "cascade")
	if len(hooksOf(t, readJSON(t, alt))) != 0 {
		t.Fatal("uninstall CASCADE_JSON")
	}
}

func TestHookCommandsUseAbsolutePaths(t *testing.T) {
	e := newInstallEnv(t)
	wd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(wd) })
	if err := os.Chdir(filepath.Dir(e.hooksDir)); err != nil {
		t.Fatal(err)
	}
	e.mustRun("install", "windsurf-hooks")
	cmd := devinCommands(t, hooksOf(t, readJSON(t, e.devin)), "Stop")[0]
	resolvedHooks, _ := filepath.EvalSymlinks(e.hooksDir)
	if !strings.Contains(cmd, e.hooksDir) && !strings.Contains(cmd, resolvedHooks) {
		t.Fatalf("relative hooks dir not made absolute: %s", cmd)
	}
}

func TestWindowsCommandSelection(t *testing.T) {
	e := newInstallEnv(t)
	old := installerGOOS
	installerGOOS = "windows"
	t.Cleanup(func() { installerGOOS = old })
	e.mustRun("install")
	cmd := devinCommands(t, hooksOf(t, readJSON(t, e.devin)), "PreToolUse")[0]
	if !strings.HasPrefix(cmd, "powershell -NoProfile -ExecutionPolicy Bypass -File ") || !strings.Contains(cmd, bootstrapPs1) {
		t.Fatalf("windows command: %s", cmd)
	}
	installerGOOS = "linux"
	e.mustRun("install")
	cmds := devinCommands(t, hooksOf(t, readJSON(t, e.devin)), "PreToolUse")
	if len(cmds) != 1 || !strings.HasPrefix(cmds[0], "bash ") {
		t.Fatalf("re-install must replace the entry with the platform one: %v", cmds)
	}
}

func TestMalformedConfigIsLeftUntouched(t *testing.T) {
	cases := map[string]string{
		"invalid JSON":       "{\"hooks\": {",
		"top-level array":    "[1, 2]",
		"top-level null":     "null",
		"hooks is a string":  `{"hooks": "nope"}`,
		"hooks is null":      `{"hooks": null}`,
		"event is an object": `{"hooks": {"PreToolUse": {"matcher": ""}}}`,
		"event is null":      `{"hooks": {"Stop": null}}`,
		"trailing garbage":   `{"hooks": {}} x`,
		"jsonc comment":      "// devin\n{\"hooks\": {}}",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			e := newInstallEnv(t)
			writeTestFile(t, e.devin, content)
			code, _, errOut := e.run("install", "--host", "both")
			if code != exitInstallBadConfig {
				t.Fatalf("exit %d, stderr %s", code, errOut)
			}
			if !strings.Contains(errOut, e.devin) || !strings.Contains(errOut, "left untouched") {
				t.Fatalf("message must name the file: %s", errOut)
			}
			if readTestFile(t, e.devin) != content {
				t.Fatal("malformed file was rewritten")
			}
			// Validation happens before any write: the healthy Cascade
			// target is not written either.
			if exists2(e.cascade) {
				t.Fatal("a target was written although another one is malformed")
			}
		})
	}
}

func TestMalformedConfigOnUninstall(t *testing.T) {
	e := newInstallEnv(t)
	writeTestFile(t, e.cascade, "{oops")
	code, _, _ := e.run("uninstall", "--host", "cascade")
	if code != exitInstallBadConfig || readTestFile(t, e.cascade) != "{oops" {
		t.Fatalf("exit %d", code)
	}
}

func TestEmptyFileAndBOMAreAccepted(t *testing.T) {
	e := newInstallEnv(t)
	writeTestFile(t, e.devin, "  \n")
	writeTestFile(t, e.cascade, "\xef\xbb\xbf{\"hooks\": {}, \"keep\": 1}")
	e.mustRun("install", "--host", "both")
	if len(hooksOf(t, readJSON(t, e.devin))) != len(devinEvents) {
		t.Fatal("empty file must count as {}")
	}
	raw := readTestFile(t, e.cascade)
	if strings.HasPrefix(raw, "\xef\xbb\xbf") || readJSON(t, e.cascade)["keep"] != float64(1) {
		t.Fatalf("BOM file: %q", raw)
	}
}

func TestMissingBootstrapFails(t *testing.T) {
	e := newInstallEnv(t)
	code, _, errOut := e.run("install", "--hooks-dir", t.TempDir())
	if code != exitInstallFailed || !strings.Contains(errOut, "missing") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if exists2(e.devin) {
		t.Fatal("nothing must be wired without a bootstrap")
	}
}

func TestFromCopiesTheBootstraps(t *testing.T) {
	e := newInstallEnv(t)
	target := filepath.Join(e.home, "managed", "hooks")
	out := e.mustRun("install", "--from", e.hooksDir, "--hooks-dir", target)
	if !strings.Contains(out, "installed "+filepath.Join(target, bootstrapSh)) {
		t.Fatalf("stdout: %s", out)
	}
	if readTestFile(t, filepath.Join(target, bootstrapPs1)) != readTestFile(t, filepath.Join(e.hooksDir, bootstrapPs1)) {
		t.Fatal("bootstrap content differs")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(target, bootstrapSh))
		if st.Mode().Perm() != 0o755 {
			t.Fatalf("sh bootstrap mode %v", st.Mode())
		}
	}
	if !strings.Contains(devinCommands(t, hooksOf(t, readJSON(t, e.devin)), "Stop")[0], target) {
		t.Fatal("commands must point at --hooks-dir, not --from")
	}
	if out := e.mustRun("install", "--from", e.hooksDir, "--hooks-dir", target); strings.Contains(out, "installed ") {
		t.Fatalf("unchanged bootstraps must not be rewritten: %s", out)
	}
}

func TestPurgeRemovesInstalledFiles(t *testing.T) {
	e := newInstallEnv(t)
	binDir := filepath.Join(e.home, ".trustguard", "bin")
	writeTestFile(t, filepath.Join(binDir, "trustguard-windsurf"), "x")
	writeTestFile(t, filepath.Join(binDir, "trustguard-windsurf-0.1.1"), "x")
	writeTestFile(t, filepath.Join(binDir, "trustguard-claude-code"), "other integration")
	e.mustRun("install")
	e.mustRun("uninstall", "--purge")
	for _, p := range []string{e.hooksDir, filepath.Join(binDir, "trustguard-windsurf"), filepath.Join(binDir, "trustguard-windsurf-0.1.1")} {
		if exists2(p) {
			t.Fatalf("%s not purged", p)
		}
	}
	if !exists2(filepath.Join(binDir, "trustguard-claude-code")) {
		t.Fatal("purge deleted another integration's binary")
	}
}

func TestInstallBinaryCopiesItself(t *testing.T) {
	e := newInstallEnv(t)
	binDir := filepath.Join(e.home, "bin")
	out := e.mustRun("install", "--install-binary", "--bin-dir", binDir)
	target := filepath.Join(binDir, binaryName())
	self, _ := os.Executable()
	if !strings.Contains(out, "installed "+target) || readTestFile(t, target) != readTestFile(t, self) {
		t.Fatalf("stdout: %s", out)
	}
	if out := e.mustRun("install", "--install-binary", "--bin-dir", binDir); !strings.Contains(out, "binary already at") {
		t.Fatalf("second run: %s", out)
	}
}

func TestSymlinkedConfigStaysALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	e := newInstallEnv(t)
	real := filepath.Join(e.home, "dotfiles", "devin.json")
	writeTestFile(t, real, "{}")
	os.MkdirAll(filepath.Dir(e.devin), 0o755)
	if err := os.Symlink(real, e.devin); err != nil {
		t.Fatal(err)
	}
	e.mustRun("install")
	if st, _ := os.Lstat(e.devin); st.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink was replaced by a file")
	}
	if len(hooksOf(t, readJSON(t, real))) != len(devinEvents) {
		t.Fatal("the link target was not updated")
	}
}

func TestQuietAndUsageErrors(t *testing.T) {
	e := newInstallEnv(t)
	if code, out, _ := e.run("install", "-q"); code != 0 || out != "" {
		t.Fatalf("quiet: exit %d, %q", code, out)
	}
	for _, args := range [][]string{
		{"--host", "vscode"},
		{"--bogus"},
		{"--purge"},
		{"--host"},
		{"--quiet=yes"},
		{"a", "b", "c"},
	} {
		if code, _, _ := e.run("install", args...); code != exitInstallUsage {
			t.Fatalf("install %v: exit %d, want %d", args, code, exitInstallUsage)
		}
	}
	if code, _, _ := e.run("uninstall", "--from", "x"); code != exitInstallUsage {
		t.Fatalf("uninstall --from: exit %d", code)
	}
	if code, out, _ := e.run("install", "--help"); code != 0 || !strings.Contains(out, "Exit codes") {
		t.Fatalf("help: %d", code)
	}
}

func TestProjectIgnoredForCascadeWarns(t *testing.T) {
	e := newInstallEnv(t)
	project := t.TempDir()
	_, _, errOut := e.run("install", "--host", "cascade", "--project", project)
	if !strings.Contains(errOut, "--project only applies to Devin Local") {
		t.Fatalf("stderr: %s", errOut)
	}
	if exists2(filepath.Join(project, ".devin", "hooks.v1.json")) {
		t.Fatal("project file written for cascade")
	}
}
