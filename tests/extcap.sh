#!/usr/bin/env bash
# Exercise the synthetic extcap source alone, in an isolated personal directory.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp" XDG_CONFIG_HOME="$tmp/.config" XDG_DATA_HOME="$tmp/.local/share"
unset WS_PLUGIN_DIR WS_EXTCAP_DIR
bash scripts/install-wireshark.sh
# In a restricted network namespace TShark can still discover extcap sources
# while dumpcap is denied physical interface enumeration. Check both names below.
LC_ALL=C timeout 15s tshark -D > "$tmp/interfaces" 2> "$tmp/diagnostics" || {
    status=$?
    cat "$tmp/diagnostics" >&2
    if [[ $status != 13 ]] || ! grep -Fq 'getifaddrs: Operation not permitted' "$tmp/diagnostics"; then
        exit "$status"
    fi
}
grep -F 'efadump-demo (' "$tmp/interfaces"
grep -F 'efadump-live (' "$tmp/interfaces"
timeout 15s tshark -n -i efadump-demo -c 6 -w "$tmp/stream.pcapng"
tshark -n -r "$tmp/stream.pcapng" -T fields -E separator=, -e efadump.op -e efadump.rc > "$tmp/actual"
cat > "$tmp/expected" <<'ROWS'
MR_DMABUF,0
MR,0
WRITE,-11
WRITE,0
SEND,0
MR_DEREG,0
ROWS
diff -u "$tmp/expected" "$tmp/actual"
bash scripts/install-wireshark.sh uninstall
test ! -e "$HOME/.local/lib/wireshark/plugins/efadump.lua"
test ! -e "$HOME/.local/lib/wireshark/extcap/efadump"
echo 'Native extcap discovery and demo capture passed'
