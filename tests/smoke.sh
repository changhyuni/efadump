#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
status=0
message=$(./bin/efadump -i demo -s 100 2>&1) || status=$?
test "$status" = 1
test "$message" = "efadump: use -s 0 or at least 65535 to keep metadata records complete"
for args in 'sockets 0 efa' 'efa 0 unknown'; do
    status=0
    ./bin/mr-workload $args >/dev/null 2>&1 || status=$?
    test "$status" = 2
done
# Raw libfabric logging can contain transport keys. Never tee it to a file.
env -u FI_LOG_LOCATION -u FI_LOG_SUBSYS -u FI_LOG_PROV FI_PROVIDER=sockets FI_HOOK=trace FI_LOG_LEVEL=trace \
    timeout 15s ./bin/loopback 2>&1 | ./bin/efadump hook --provider sockets --json | \
    python3 -c '
import sys,json
rows=[json.loads(line) for line in sys.stdin]
ops={(r["op"], r.get("bytes")) for r in rows}
assert {("MR",64), ("RECV",64), ("SEND",16), ("WRITE",48), ("READ",32)} <= ops, ops
assert sum(r["op"]=="CQ" for r in rows)==4, ops
assert all(r["provider"]=="sockets" and r["source"]=="hook" for r in rows)
assert all(r["status"]!="error" for r in rows)
assert len({r["pid"] for r in rows})==1
assert any(r.get("hmem")=="SYSTEM" and r.get("remote")=="RW" for r in rows)
print("sockets loopback: PASS (%d rows, data verified by workload)" % len(rows))
'
env -u FI_LOG_LOCATION -u FI_LOG_SUBSYS -u FI_LOG_PROV FI_PROVIDER=sockets FI_HOOK=trace FI_LOG_LEVEL=trace \
    timeout 15s ./bin/mr-workload sockets 0 2>&1 | ./bin/efadump hook --provider sockets --json | \
    python3 -c '
import sys,json
rows=[json.loads(line) for line in sys.stdin]
assert [r.get("bytes") for r in rows] == [65536,1048576,4194304]*3
assert all(r["op"]=="MR" and r.get("remote")=="none" and r.get("hmem")=="SYSTEM" for r in rows)
print("MR workload: PASS (9 registrations, three sizes)")
'
