# SPDX-License-Identifier: BSD-2-Clause
"""Generate an isolated EFA lab and exercise its Pods using kubectl."""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP = "efadump-lab"
PREFIX = """set -euo pipefail
export PATH="/opt/amazon/efa/bin:$PATH"
export LD_LIBRARY_PATH="/opt/amazon/efa/lib64:/opt/amazon/efa/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export FI_PROVIDER=efa
unset FI_HOOK FI_LOG_LEVEL FI_LOG_PROV FI_LOG_SUBSYS FI_LOG_LOCATION
"""
ENTRY = (
    PREFIX
    + """
fi_info -p efa -t FI_EP_RDM > /lab/fi-info
grep -Eq '^[[:space:]]*provider:[[:space:]]+efa[[:space:]]*$' /lab/fi-info
grep -Eq 'FI_EP_RDM' /lab/fi-info
echo "EFA RDM provider visible. Waiting for the driver test."
touch /lab/ready
while [ ! -f /lab/start ]; do sleep 1; done
exec /lab/mr-workload efa 0
"""
)
TRACE = (
    PREFIX
    + """
export FI_HOOK=trace FI_LOG_LEVEL=trace
timeout 120s "$@" 2>&1 | env -u FI_HOOK -u FI_LOG_LEVEL /lab/efadump hook --provider efa -w -
"""
)
TARGET = """set -euo pipefail
test -x /lab/mr-workload
test ! -e /lab/start
umask 077
printf '%s' "$1" > /lab/target
"""
TRIGGER = """set -euo pipefail
test -x /lab/mr-workload
test ! -e /lab/start
test "$(cat /lab/target)" = "$1"
touch /lab/start
"""
STAGE = """set -euo pipefail
umask 077
test -f /lab/ready
test ! -f /lab/start
name="$1"
f=$(mktemp /lab/.copy.XXXXXX)
trap 'rm -f "$f"' EXIT
cat > "$f"
printf '%s  %s\\n' "$2" "$f" | sha256sum -c - >&2
chmod 700 "$f"
mv "$f" "/lab/$name"
"""


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def setting(name):
    val = os.environ.get(name, "")
    require(val and val.strip() == val, "Set " + name)
    return val


def pod_name(side):
    return "efadump-" + side.lower()


def manifest(ns, nodes, image, device_class="", huge="512Mi", toleration=""):
    require(len(nodes) == len(set(nodes)), "Use two distinct worker nodes.")
    require(
        re.fullmatch(r"[1-9][0-9]*(?:Mi|Gi)", huge)
        and (huge.endswith("Gi") or int(huge[:-2]) % 2 == 0),
        "HUGEPAGES must be a positive multiple of 2 MiB, e.g. 512Mi.",
    )
    require(not re.search(r"\s", image), "Use a valid EFA image reference.")
    items = []
    if device_class:
        items.append(
            {
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceClaimTemplate",
                "metadata": {"name": APP, "namespace": ns},
                "spec": {
                    "spec": {
                        "devices": {
                            "requests": [
                                {
                                    "name": "efa",
                                    "exactly": {"deviceClassName": device_class, "count": 1},
                                }
                            ]
                        }
                    }
                },
            }
        )
    for side, node in zip("ab", nodes):
        base = {"hugepages-2Mi": huge}
        if not device_class:
            base["vpc.amazonaws.com/efa"] = "1"
        res = {
            "requests": dict(base, cpu="250m", memory="256Mi"),
            "limits": dict(base, cpu="1", memory="1Gi"),
        }
        spec = {
            "automountServiceAccountToken": False,
            "restartPolicy": "Never",
            "activeDeadlineSeconds": 1200,
            "terminationGracePeriodSeconds": 5,
            "nodeSelector": {"kubernetes.io/arch": "amd64", "kubernetes.io/os": "linux"},
            "affinity": {
                "nodeAffinity": {
                    "requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [
                            {
                                "matchFields": [
                                    {"key": "metadata.name", "operator": "In", "values": [node]}
                                ]
                            }
                        ]
                    }
                }
            },
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "fsGroup": 1000,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "lab",
                    "image": image,
                    "command": ["/bin/bash", "-c", ENTRY],
                    "resources": res,
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "readinessProbe": {
                        "exec": {"command": ["/bin/bash", "-c", "test -f /lab/ready"]},
                        "periodSeconds": 3,
                        "timeoutSeconds": 2,
                    },
                    "volumeMounts": [
                        {"name": "lab", "mountPath": "/lab"},
                        {"name": "huge", "mountPath": "/dev/hugepages"},
                    ],
                }
            ],
            "volumes": [
                {"name": "lab", "emptyDir": {"sizeLimit": "64Mi"}},
                {"name": "huge", "emptyDir": {"medium": "HugePages-2Mi", "sizeLimit": huge}},
            ],
        }
        if toleration:
            key, sep, value = toleration.partition("=")
            require(key and sep, "Use TOLERATE=key=value for a NoSchedule taint.")
            spec["tolerations"] = [
                {"key": key, "operator": "Equal", "value": value, "effect": "NoSchedule"}
            ]
        if device_class:
            spec["resourceClaims"] = [{"name": "efa", "resourceClaimTemplateName": APP}]
            res["claims"] = [{"name": "efa"}]
        items.append(
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": pod_name(side),
                    "namespace": ns,
                    "labels": {"app.kubernetes.io/name": APP},
                },
                "spec": spec,
            }
        )
    return {"apiVersion": "v1", "kind": "List", "items": items}


def kubectl(*args, **kw):
    return subprocess.run(["kubectl", "-n", setting("NS"), *args], check=True, **kw)


def remote(side, cmd, *args, data=None, out=None):
    opts = ["-i"] if data is not None else []
    return kubectl(
        "exec",
        *opts,
        pod_name(side),
        "-c",
        "lab",
        "--",
        "/bin/bash",
        "-c",
        cmd,
        "lab",
        *args,
        input=data,
        stdout=out,
        timeout=150,
    )


def inspect_pod(side):
    name = pod_name(side)
    p = json.loads(kubectl("get", "pod", name, "-o", "json", stdout=subprocess.PIPE).stdout)
    require(p["metadata"].get("labels", {}).get("app.kubernetes.io/name") == APP, name + " is not a lab Pod.")
    c = next((x for x in p["spec"]["containers"] if x["name"] == "lab"), {})
    require(
        c.get("image") == setting("IMAGE") and c.get("command", [])[-1:] == [ENTRY],
        "Image or lab entrypoint differs. Check the selected context and manifest.",
    )
    require(p["spec"].get("nodeName") == setting("NODE_" + side.upper()), "Unexpected worker.")
    status = next((x for x in p["status"].get("containerStatuses", []) if x["name"] == "lab"), {})
    require(status.get("ready"), "Wait for " + name + " to become Ready.")
    require(status.get("containerID") and p["metadata"].get("uid"), "Missing Pod or container identity.")
    return p, status["containerID"]


def verify_target(side, pod, cid):
    current, current_id = inspect_pod(side)
    require(
        current["metadata"]["uid"] == pod["metadata"]["uid"] and current_id == cid,
        "Lab Pod or container changed. Stop and select the target again.",
    )


def preflight(side):
    """Read only this lab Pod and, for DRA, its generated claim."""
    pod, cid = inspect_pod(side)
    container = next(c for c in pod["spec"]["containers"] if c["name"] == "lab")
    resources = container["resources"]
    efa = "vpc.amazonaws.com/efa"
    counts = [resources.get(k, {}).get(efa) for k in ("requests", "limits")]
    if not os.environ.get("EFA_CLASS"):
        require(counts == ["1", "1"] and not resources.get("claims"), "Expected one device plugin EFA.")
        result = "device plugin, one EFA requested"
    else:
        require(
            counts == [None, None] and resources.get("claims") == [{"name": "efa"}],
            "Expected the lab DRA claim.",
        )
        statuses = pod["status"].get("resourceClaimStatuses", [])
        name = next((c.get("resourceClaimName") for c in statuses if c["name"] == "efa"), None)
        require(name and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name), "No generated EFA claim.")
        claim = json.loads(kubectl("get", "resourceclaim", name, "-o", "json", stdout=subprocess.PIPE).stdout)
        requests = claim["spec"]["devices"]["requests"]
        require(
            len(requests) == 1 and requests[0].get("name") == "efa"
            and requests[0].get("exactly", {}).get("deviceClassName") == setting("EFA_CLASS"),
            "Unexpected EFA device class.",
        )
        status = claim.get("status", {})
        require(
            any(x.get("uid") == pod["metadata"]["uid"] for x in status.get("reservedFor", [])),
            "Claim is not reserved for the current Pod.",
        )
        devices = status.get("allocation", {}).get("devices", {}).get("results", [])
        require(
            len(devices) == 1 and devices[0].get("driver") == "dra.net"
            and devices[0].get("request") == "efa" and devices[0].get("device"),
            "Expected one EFA allocation from DRANET.",
        )
        result = "DRA, one EFA allocated"
    verify_target(side, pod, cid)
    print(f"Pod {side.upper()} ready ({result}). GPU locality unknown.")


def stage(side):
    binaries = [ROOT / "bin" / name for name in ("efadump", "mr-workload")]
    require(
        all(path.is_file() for path in binaries),
        "Run make bin/efadump bin/mr-workload at the repository root.",
    )
    p, cid = inspect_pod(side)
    print(p["metadata"]["name"], p["spec"]["nodeName"], cid, flush=True)
    for path in binaries:
        verify_target(side, p, cid)
        buf = path.read_bytes()
        remote(side, STAGE, path.name, hashlib.sha256(buf).hexdigest(), data=buf)
    verify_target(side, p, cid)
    remote(
        side,
        PREFIX
        + """
/lab/efadump --version
echo "Locked memory limit (KiB): $(ulimit -l)"
/lab/mr-workload efa 0
""",
    )
    verify_target(side, p, cid)


def check(rows, mode):
    require(
        rows
        and all(
            e["provider"] == "efa" and e["source"] == "hook" and not e.get("synthetic") for e in rows
        ),
        "Unexpected source or provider.",
    )
    require(not any(e["status"] == "error" or e.get("incomplete") for e in rows),
            "The trace contains errors or incomplete events.")
    require(len({e["pid"] for e in rows}) == 1, "Expected one workload PID per capture.")
    if mode == "mr":
        sizes = [e.get("bytes") for e in rows if e["op"] == "MR" and e["status"] == "ok"]
        require(
            sizes == [65536, 1048576, 4194304] * 3,
            "Expected 9 MR records in order. Check hook format and provider coverage. Observed "
            + str(sizes),
        )
        return "9 MR records at 64 KiB, 1 MiB and 4 MiB."
    else:
        counts = {
            op: sum(
                e["op"] == op and e["status"] == "accepted" and e.get("bytes") == 4096 for e in rows
            )
            for op in ("SEND", "RECV")
        }
        require(
            min(counts.values()) >= 16,
            f"Expected at least 16 sends and receives of 4 KiB. Got {counts}. Check hook coverage.",
        )
        cq = sum(e["op"] == "CQ" for e in rows)
        return f"4 KiB SEND {counts['SEND']}, RECV {counts['RECV']}, CQ records {cq}."


def capture(mode, baseline=False, fabric=None):
    side = "b" if mode == "client" else "a"
    p, cid = inspect_pod(side)
    args = ["/lab/mr-workload", "efa", "0"]
    if fabric:
        args.append(fabric)
    if mode != "mr":
        other = "b" if side == "a" else "a"
        peer, peer_id = inspect_pod(other)
        require(p["spec"]["nodeName"] != peer["spec"]["nodeName"], "Pods share a node.")
        args = ["fi_pingpong", "-p", "efa", "-e", "rdm", "-I", "16", "-S", "4096", "-c"]
        if mode == "client":
            addr = ipaddress.ip_address(peer["status"]["podIP"])
            require(addr.version == 4, "Use an IPv4 lab for this example.")
            args.append(str(addr))
    if mode == "server":
        print("Starting the server on A. Run the client from another terminal within 120s.", flush=True)
    if baseline:
        remote(side, PREFIX + 'timeout 120s "$@"', *args)
        verify_target(side, p, cid)
        verify_target(other, peer, peer_id)
        print("PASS: untraced", mode)
        return
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "capture.pcapng"
        with path.open("wb") as stream:
            remote(side, TRACE, *args, out=stream)
        verify_target(side, p, cid)
        if mode != "mr":
            verify_target(other, peer, peer_id)
        raw = path.read_bytes()
        decoded = remote(side, "exec /lab/efadump -r - --json", data=raw, out=subprocess.PIPE)
        verify_target(side, p, cid)
        rows = [json.loads(line) for line in decoded.stdout.splitlines()]
        with tempfile.NamedTemporaryFile(
            dir=".", prefix="efa-" + mode + "-", suffix=".pcapng", delete=False
        ) as output:
            output.write(raw)
            print("Capture:", output.name)
        print("PASS:", check(rows, mode))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=("render", "preflight", "stage", "mr", "server", "client", "target", "trigger"),
        help="Render locally, stage binaries, run a workload, or prepare and trigger the optional driver test.",
    )
    parser.add_argument("--baseline", action="store_true", help="Run server or client without tracing.")
    parser.add_argument("--fabric", choices=("efa", "efa-direct"), help="Request an exact MR fabric.")
    opts = parser.parse_args()
    mode = opts.command
    require(not opts.baseline or mode in ("server", "client"), "--baseline requires server or client.")
    require(not opts.fabric or mode == "mr", "--fabric requires mr.")
    ns = setting("NS")
    nodes = [setting("NODE_A")]
    if os.environ.get("NODE_B"):
        nodes.append(setting("NODE_B"))
    if mode == "render":
        doc = manifest(
            ns,
            nodes,
            setting("IMAGE"),
            os.environ.get("EFA_CLASS", ""),
            os.environ.get("HUGEPAGES", "512Mi"),
            os.environ.get("TOLERATE", ""),
        )
        print(json.dumps(doc, indent=2))
    elif mode == "preflight":
        for side in "ab"[: len(nodes)]:
            preflight(side)
    elif mode == "stage":
        for side in "ab"[: len(nodes)]:
            stage(side)
    elif mode == "target":
        p, cid = inspect_pod("a")
        require(re.fullmatch(r"containerd://[0-9a-f]{64}", cid), "Expected a containerd ID.")
        remote("a", TARGET, hashlib.sha256(cid.encode()).hexdigest())
        verify_target("a", p, cid)
        print("Node:", p["spec"]["nodeName"])
        print("CID=" + cid.split("://")[1])
    elif mode == "trigger":
        _, cid = inspect_pod("a")
        expected = setting("CID")
        require(
            re.fullmatch(r"[0-9a-f]{64}", expected) and cid == "containerd://" + expected,
            "Lab container changed. Repeat target selection and attach to the new process.",
        )
        remote("a", TRIGGER, hashlib.sha256(cid.encode()).hexdigest())
        print("The main container will exec mr-workload and exit. Inspect Pod status and logs.")
    else:
        if mode in ("client", "server"):
            require(len(nodes) == 2, "Set NODE_B and deploy both Pods first.")
        capture(mode, opts.baseline, opts.fabric)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as e:
        sys.exit(
            f"Command failed (exit {e.returncode}). Check the Pod, binaries, provider and trace hook."
        )
    except (OSError, subprocess.TimeoutExpired, KeyError, ValueError) as e:
        sys.exit(str(e))
