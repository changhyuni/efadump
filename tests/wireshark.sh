#!/usr/bin/env bash
# Native packet dissection tests. No devices or live capture privileges required.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp" XDG_CONFIG_HOME="$tmp/.config" XDG_DATA_HOME="$tmp/.local/share"
./bin/efadump demo -w - > "$tmp/capture.pcapng"
cmp examples/efadump-demo.pcapng "$tmp/capture.pcapng"
capture="$tmp/capture.pcapng"
check() {
    local want=$1 filter=$2 count
    shift 2
    count=$(tshark -n "$@" -r "$capture" -Y "$filter" -T fields -e frame.number | wc -l)
    if [[ $count -ne $want ]]; then
        echo "expected $want, got $count for $filter" >&2
        exit 1
    fi
}
check 6 'json'
check 2 'json.value.string == "WRITE"'
check 1 'frame.comment contains "RETRY"'
lua=(-X "lua_script:$PWD/wireshark/efadump.lua")
check 6 'efadump.pid == 4242' "${lua[@]}"
check 1 'efadump.op == "WRITE" && efadump.retry && efadump.rc == -11' "${lua[@]}"
check 5 'efadump.bytes >= 1048576' "${lua[@]}"
check 1 'efadump.hmem == "CUDA"' "${lua[@]}"
check 2 'efadump.mr == "m18e70"' "${lua[@]}"
check 0 '_ws.malformed || _ws.lua.error' "${lua[@]}"
capture=examples/sockets-loopback.pcapng
check 9 'json'
check 4 'efadump.op == "CQ"' "${lua[@]}"
check 1 'efadump.op == "WRITE" && efadump.bytes == 48' "${lua[@]}"
check 9 'efadump.provider == "sockets"' "${lua[@]}"
check 0 '_ws.malformed || _ws.lua.error' "${lua[@]}"
echo 'TShark filters passed for both captures'
