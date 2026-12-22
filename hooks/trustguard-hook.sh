#!/bin/sh
# Bootstrap for the TrustGuard Windsurf hooks (macOS/Linux).
#
# Cascade runs this script through bash on each hook event. It executes trustguard-windsurf
# from the PATH when present (manual/MDM installs win); otherwise it installs
# the pinned release for this OS/arch into ~/.trustguard/bin in the background,
# verifying its SHA-256 against the table below, and evaluates from the next
# event on. Every bootstrap failure fails open (Cascade must never brick) with a
# warning on stderr: exit 0 with no output lets the action proceed.
#
# Installer mode, for endpoints with nothing but what the OS ships:
#
#   sh trustguard-hook.sh install   [options]   wire the hooks (Devin Local by default)
#   sh trustguard-hook.sh uninstall [options]   remove the TrustGuard entries
#
# resolves the binary the same way, downloads the pinned release in the
# foreground when none is installed, and hands over to
# `trustguard-windsurf install|uninstall`, which does the merge on every OS
# (`trustguard-windsurf install --help` lists the options). install copies
# this script and its PowerShell twin into the hooks dir first. Unlike a hook
# event, installer mode fails loudly: any problem exits non-zero.
#
# The VERSION and SHA256_* table are updated per release.
set -u

VERSION="0.1.5"
BASE_URL="${TRUSTGUARD_WINDSURF_DOWNLOAD_BASE:-https://github.com/NeuralTrust/trustguard-windsurf-plugin/releases/download}"
BIN_DIR="${TRUSTGUARD_WINDSURF_BIN_DIR:-$HOME/.trustguard/bin}"

# Per-platform SHA-256 of the release binaries (filled per release).
SHA256_darwin_amd64="11faad5fe78b574afd8488938cf3c55d577fb635ffdaf93417c8cd89575d8e16"
SHA256_darwin_arm64="593a5fa27cf4997b17b7c6daa326f6f83d565640e724d1994df69295b4f59974"
SHA256_linux_amd64="1a040f5abc3bd85898bf0e659632f399c90597daf2332d5a8e78813025a9bc49"
SHA256_linux_arm64="755552637213a84d7f3d22e071e086d62d44de05cf7da1fcd717aa065f8fc738"
SHA256_windows_amd64="d0954261afd602766469d9218403e6e9d7043299c4634e1866d0a7cfb07a1bac"
SHA256_windows_arm64="e36fbc44cdca59e3835f96c73d4bb745e470c25c2faef541061403bc47ad9118"

# Hosts run the bootstrap without arguments: that is a hook event.
MODE="hook"
case "${1:-}" in
    install | uninstall)
        MODE="$1"
        shift
        if [ "$MODE" = install ]; then
            SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || {
                echo "trustguard-windsurf installer: cannot locate the bootstrap directory" >&2
                exit 1
            }
            set -- --from "$SCRIPT_DIR" "$@"
        fi
        ;;
    *) set -- ;;
esac

fail_open() {
    if [ "$MODE" != hook ]; then
        echo "trustguard-windsurf installer: $1" >&2
        exit 1
    fi
    echo "trustguard-windsurf bootstrap: $1 — allowing without evaluation" >&2
    # Exit 0 is allow in the Cascade contract; stdout stays empty so nothing
    # is shown in the Cascade panel.
    exit 0
}

if command -v trustguard-windsurf >/dev/null 2>&1; then
    exec trustguard-windsurf "$MODE" "$@"
fi

EXT=""
case "$(uname -s)" in
    Darwin) OS="darwin" ;;
    Linux) OS="linux" ;;
    MINGW* | MSYS* | CYGWIN*) OS="windows" EXT=".exe" ;;
    *) OS="" ;;
esac

# Local and MDM installs use the stable, unversioned filename.
LOCAL_BIN="$BIN_DIR/trustguard-windsurf$EXT"
if [ -x "$LOCAL_BIN" ]; then
    exec "$LOCAL_BIN" "$MODE" "$@"
fi

BIN="$BIN_DIR/trustguard-windsurf-$VERSION$EXT"
if [ -x "$BIN" ]; then
    exec "$BIN" "$MODE" "$@"
fi

if [ -z "$OS" ]; then
    fail_open "unsupported OS $(uname -s); install trustguard-windsurf manually"
fi
case "$(uname -m)" in
    x86_64 | amd64) ARCH="amd64" ;;
    arm64 | aarch64) ARCH="arm64" ;;
    *) fail_open "unsupported arch $(uname -m); install trustguard-windsurf manually" ;;
esac

WANT_SHA=$(eval "printf '%s' \"\${SHA256_${OS}_${ARCH}:-}\"")
if [ -z "$WANT_SHA" ]; then
    fail_open "no pinned checksum for ${OS}/${ARCH} (release ${VERSION} not published yet?); install trustguard-windsurf manually"
fi

URL="$BASE_URL/v$VERSION/trustguard-windsurf_${VERSION}_${OS}_${ARCH}${EXT}"
mkdir -p "$BIN_DIR" 2>/dev/null || fail_open "cannot create $BIN_DIR"

install_binary() {
    TMP="$BIN.download.$$"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 5 --max-time 300 -o "$TMP" "$URL" || { rm -f "$TMP"; return 1; }
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 300 -O "$TMP" "$URL" || { rm -f "$TMP"; return 1; }
    else
        return 1
    fi

    if command -v sha256sum >/dev/null 2>&1; then
        GOT_SHA=$(sha256sum "$TMP" | cut -d' ' -f1)
    elif command -v shasum >/dev/null 2>&1; then
        GOT_SHA=$(shasum -a 256 "$TMP" | cut -d' ' -f1)
    else
        rm -f "$TMP"
        return 1
    fi
    if [ "$GOT_SHA" != "$WANT_SHA" ]; then
        rm -f "$TMP"
        return 1
    fi

    chmod 0755 "$TMP" || { rm -f "$TMP"; return 1; }
    mv -f "$TMP" "$BIN" || { rm -f "$TMP"; return 1; }
}

# Installer mode needs the binary now: fetch it in the foreground.
if [ "$MODE" != hook ]; then
    install_binary || fail_open "could not download and verify $URL"
    exec "$BIN" "$MODE" "$@"
fi

LOCK="$BIN_DIR/install-windsurf-$VERSION.lock"
if [ -d "$LOCK" ] && [ -n "$(find "$LOCK" -maxdepth 0 -mmin +10 2>/dev/null)" ]; then
    rmdir "$LOCK" 2>/dev/null || :
fi
if mkdir "$LOCK" 2>/dev/null; then
    ( install_binary; rmdir "$LOCK" 2>/dev/null ) >/dev/null 2>&1 &
fi
fail_open "trustguard-windsurf $VERSION not installed yet; fetching it in the background"
