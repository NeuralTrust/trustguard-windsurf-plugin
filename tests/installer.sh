#!/bin/sh
# End-to-end test of the hook installer as an endpoint runs it: the POSIX
# bootstrap in installer mode handing over to trustguard-windsurf. No Python
# and no make; jq only reads the results.
#
#   sh tests/installer.sh path/to/trustguard-windsurf
set -eu

ROOT=$(cd -- "$(dirname "$0")/.." && pwd)
BINARY=$(cd -- "$(dirname "$1")" && pwd)/$(basename "$1")
HOOK="$ROOT/hooks/trustguard-hook.sh"
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/trustguard-installer.XXXXXX")
TEST_ROOT=$(cd -- "$TEST_ROOT" && pwd -P)
trap 'rm -rf "$TEST_ROOT"' EXIT HUP INT TERM

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}
command -v jq >/dev/null 2>&1 || fail "jq is needed to read the results"

export HOME="$TEST_ROOT/home"
export TRUSTGUARD_WINDSURF_BIN_DIR="$HOME/.trustguard/bin"
HOOKS_DIR="$HOME/.trustguard/windsurf-hooks"
DEVIN="$HOME/.config/devin/config.json"
CASCADE="$HOME/.codeium/windsurf/hooks.json"
PROJECT="$TEST_ROOT/project"
mkdir -p "$TRUSTGUARD_WINDSURF_BIN_DIR" "$(dirname "$DEVIN")" "$(dirname "$CASCADE")" "$PROJECT"
cp "$BINARY" "$TRUSTGUARD_WINDSURF_BIN_DIR/trustguard-windsurf"
chmod 0755 "$TRUSTGUARD_WINDSURF_BIN_DIR/trustguard-windsurf"

# Only what ships with the OS on the PATH.
bootstrap() {
    env PATH=/usr/bin:/bin sh "$HOOK" "$@"
}

check() {
    jq -e "$2" "$1" >/dev/null || fail "$3 ($1: $2)"
}

# Someone else's hooks and settings, which must survive every step.
cat > "$DEVIN" <<'JSON'
{
  "model": "swe-1",
  "hooks": {
    "SessionStart": [{"matcher": "", "hooks": [{"type": "command", "command": "echo start"}]}],
    "PreToolUse": [{"matcher": "exec", "hooks": [{"type": "command", "command": "audit && log"}]}]
  }
}
JSON
cat > "$CASCADE" <<'JSON'
{"hooks": {"pre_run_command": [{"command": "my-linter"}]}, "other": 1}
JSON

# --- install --------------------------------------------------------------
bootstrap install --host both --project "$PROJECT" 2>"$TEST_ROOT/stderr" >/dev/null ||
    fail "install exited $?"
grep -q 'evaluates every event twice' "$TEST_ROOT/stderr" || fail "--host both must warn"
[ -x "$HOOKS_DIR/trustguard-hook.sh" ] || fail "sh bootstrap not installed"
[ -f "$HOOKS_DIR/trustguard-hook.ps1" ] || fail "ps1 bootstrap not installed"

WANT=$(printf 'bash "%s"' "$HOOKS_DIR/trustguard-hook.sh" | jq -Rs .)
check "$DEVIN" '.hooks | keys | length == 5' "Devin: four events plus SessionStart"
check "$DEVIN" '.model == "swe-1"' "Devin: unrelated key lost"
check "$DEVIN" '.hooks.SessionStart[0].hooks[0].command == "echo start"' "Devin: foreign event lost"
check "$DEVIN" '.hooks.PreToolUse | length == 2' "Devin: foreign PreToolUse hook lost"
check "$DEVIN" '.hooks.PreToolUse[0].hooks[0].command == "audit && log"' "Devin: foreign hook changed"
for ev in UserPromptSubmit PreToolUse PostToolUse Stop; do
    check "$DEVIN" ".hooks.$ev[-1] == {\"matcher\": \"\", \"hooks\": [{\"type\": \"command\", \"command\": $WANT, \"timeout\": 30}]}" "Devin: $ev entry"
done
check "$CASCADE" '.hooks | keys | length == 7' "Cascade: seven events"
check "$CASCADE" '.other == 1 and .hooks.pre_run_command[0] == {"command": "my-linter"}' "Cascade: foreign entry lost"
check "$CASCADE" '.hooks.pre_run_command[1].show_output == true and (.hooks.post_cascade_response[0] | has("show_output") | not)' "Cascade: show_output"
check "$CASCADE" '.hooks.pre_user_prompt[0].powershell | endswith("trustguard-hook.ps1\"")' "Cascade: powershell command"
check "$PROJECT/.devin/hooks.v1.json" '(keys | length == 4) and (has("hooks") | not)' "project hooks.v1.json"

# --- idempotent re-apply ----------------------------------------------------
snapshot() { cat "$DEVIN" "$CASCADE" "$PROJECT/.devin/hooks.v1.json" | cksum; }
before=$(snapshot)
bootstrap install --host both --project "$PROJECT" -q 2>/dev/null || fail "re-install exited $?"
[ "$(snapshot)" = "$before" ] || fail "re-running install changed the configs"

# --- malformed config: exit 3, file untouched ------------------------------
BROKEN="$TEST_ROOT/broken.json"
printf '{"hooks": {' > "$BROKEN"
set +e
bootstrap install --devin-config "$BROKEN" -q 2>"$TEST_ROOT/stderr"
status=$?
set -e
[ "$status" -eq 3 ] || fail "malformed config must exit 3, got $status"
[ "$(cat "$BROKEN")" = '{"hooks": {' ] || fail "malformed config was rewritten"
grep -qF "$BROKEN" "$TEST_ROOT/stderr" || fail "the error must name the file"

set +e
bootstrap install --host nope 2>/dev/null
status=$?
set -e
[ "$status" -eq 2 ] || fail "a bad --host must exit 2, got $status"

# --- uninstall --------------------------------------------------------------
bootstrap uninstall --host both --project "$PROJECT" >/dev/null 2>&1 || fail "uninstall exited $?"
for f in "$DEVIN" "$CASCADE" "$PROJECT/.devin/hooks.v1.json"; do
    if grep -q trustguard-hook "$f"; then fail "TrustGuard entries left in $f"; fi
done
check "$DEVIN" '.hooks | keys == ["PreToolUse", "SessionStart"]' "Devin: emptied events must be dropped"
check "$DEVIN" '.model == "swe-1" and .hooks.PreToolUse[0].hooks[0].command == "audit && log"' "Devin: foreign data after uninstall"
check "$CASCADE" '.hooks == {"pre_run_command": [{"command": "my-linter"}]} and .other == 1' "Cascade after uninstall"
check "$PROJECT/.devin/hooks.v1.json" '. == {}' "project file after uninstall"

before=$(snapshot)
bootstrap uninstall --host both --project "$PROJECT" -q 2>/dev/null || fail "second uninstall exited $?"
[ "$(snapshot)" = "$before" ] || fail "a second uninstall changed the configs"

# --- purge ------------------------------------------------------------------
bootstrap install -q 2>/dev/null || fail "install before purge exited $?"
bootstrap uninstall --purge -q 2>/dev/null || fail "uninstall --purge exited $?"
[ ! -e "$HOOKS_DIR" ] || fail "--purge left the hooks dir"
[ ! -e "$TRUSTGUARD_WINDSURF_BIN_DIR/trustguard-windsurf" ] || fail "--purge left the binary"

printf 'installer tests passed\n'
