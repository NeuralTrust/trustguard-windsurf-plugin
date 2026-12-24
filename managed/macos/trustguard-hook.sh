#!/bin/sh
# Run only the matching release and the managed Dev configuration.
set -eu
dir=${0%/*}
config="$dir/../../windsurf.json"
if [ ! -r "$config" ] || [ ! -s "$config" ]; then
    echo "TrustGuard Windsurf Dev configuration is missing or unreadable" >&2
    exit 1
fi
exec /usr/bin/env -i PATH=/usr/bin:/bin \
    TRUSTGUARD_WINDSURF_SYSTEM_CONFIG="$config" TRUSTGUARD_WINDSURF_CONFIG=/dev/null \
    "$dir/trustguard-windsurf" hook
