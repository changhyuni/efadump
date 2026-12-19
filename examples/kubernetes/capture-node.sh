#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Run on the selected test worker only. This script does not modify the cluster.
set -euo pipefail
umask 077
ns=${1:?Usage: bash capture-node.sh NAMESPACE CONTAINER_ID}
cid=${2:?Pass the full ID printed by lab.py target}
[[ "$cid" =~ ^[a-f0-9]{64}$ ]] || { echo 'Expected a full containerd ID.' >&2; exit 2; }
dir=$(cd "$(dirname "$0")" && pwd)
tool="$dir/../../bin/efadump"
admin=()
if (( EUID != 0 )); then admin=(sudo); fi
command -v jq >/dev/null || { echo 'jq is required on the worker.' >&2; exit 2; }
resolve_lab_pid() {
  "${admin[@]}" crictl inspect "$cid" | jq -er --arg id "$cid" --arg ns "$ns" '
    select(.status.id == $id and .status.state == "CONTAINER_RUNNING"
       and .status.metadata.name == "lab"
       and .status.labels["io.kubernetes.pod.name"] == "efadump-a"
       and .status.labels["io.kubernetes.pod.namespace"] == $ns)
    | .info.pid | tonumber | select(. > 1)'
}
pid=$(resolve_lab_pid) || { echo 'Could not resolve the running lab container on this worker.' >&2; exit 2; }
[[ "$pid" =~ ^[0-9]+$ ]] || exit 2
"${admin[@]}" grep -Fq -- "$cid" "/proc/$pid/cgroup" || {
  echo 'Container identity is not visible in this host cgroup. Stopping.' >&2; exit 2;
}
echo "Selected $ns/efadump-a, container lab, host PID $pid"
"${admin[@]}" "$tool" doctor --pid "$pid"
[[ "$(resolve_lab_pid)" == "$pid" ]] || exit 2
out=$(mktemp -d "$PWD/efadump-driver.XXXXXXXX")
echo "Private output directory: $out"
echo 'After "tracing host pid=" appears, export the selected CID and run python3 lab.py trigger on the workstation.'
log="$out/capture.log"
echo 'lab_driver=1' > "$log"
# Wait for tee before writing the exit record. Keep binary output separate.
set +e
{
  "${admin[@]}" "$tool" -i driver --pid "$pid" --duration 120s --mr-summary -w - > "$out/driver.pcapng"
} 2>&1 | tee -a "$log" >&2
status=("${PIPESTATUS[@]}")
set -e
if (( status[1] != 0 )); then exit "${status[1]}"; fi
echo "capture_exit=${status[0]}" >> "$log"
if (( status[0] != 0 )); then exit "${status[0]}"; fi
replay=0
count=$("$tool" -r "$out/driver.pcapng" --count --mr-summary 'driver and mr and not synthetic') || replay=$?
echo "replay_exit=$replay replay_events=$count" >> "$log"
if (( replay != 0 )); then exit "$replay"; fi
echo "Replayed $count driver MR events."
echo 'Compare the MR pairs with the Pod exit status. Check loss counters in capture.log.'
