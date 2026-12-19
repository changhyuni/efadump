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
# Round trips through native tools. The CLI re-reads the typed event body.
capture="$tmp/filtered.pcapng"
tshark -n -r "$tmp/capture.pcapng" -Y 'json.value.string == "WRITE"' -w "$capture"
test "$(./bin/efadump -r "$capture" --count write)" = 2
editcap -F pcap "$capture" "$tmp/legacy.pcap"
test "$(./bin/efadump -r "$tmp/legacy.pcap" --count 'write retry')" = 1
./bin/efadump -r "$tmp/legacy.pcap" -w - 'retry' |
    tshark -n "${lua[@]}" -r - -T fields -e efadump.rc > "$tmp/retry"
grep -Fx -- '-11' "$tmp/retry"
test "$(./bin/efadump -r examples/sockets-loopback.pcapng --count 'hook cq')" = 4
echo 'Replay, classic pcap and pipeline passed'

capture="$tmp/errors.pcapng"
for provider in efa efa-direct sockets; do
    for code in 10 13 15 999; do
        printf '{"time":"2026-01-01T00:00:00Z","source":"hook","provider":"%s","pid":7,"op":"CQ_ERR","status":"error","cq_err":5,"prov_errno":%d,"synthetic":true}\n' "$provider" "$code"
    done
done | ./bin/efadump convert -w "$capture"
check 12 'efadump.cq_err == 5' "${lua[@]}"
check 2 'efadump.prov_errno == 10 && efadump.efa_status == "receiver not ready"' "${lua[@]}"
check 2 'efadump.prov_errno == 13 && efadump.efa_status == "peer stopped responding"' "${lua[@]}"
check 2 'efadump.prov_errno == 15 && efadump.efa_status == "peer never responded"' "${lua[@]}"
check 0 'efadump.efa_status && (efadump.provider == "sockets" || efadump.prov_errno == 999)' "${lua[@]}"
check 0 '_ws.malformed || _ws.lua.error' "${lua[@]}"
echo 'EFA completion error filters passed'
