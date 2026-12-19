# SPDX-License-Identifier: BSD-2-Clause
"""Inspect GPU and EFA placement for one running container using kubectl get."""

import argparse
import json
import re
import subprocess
import sys

from lab import require

GPU = "gpu.nvidia.com"
NET = "dra.net"
ROOT = "resource.kubernetes.io/pcieRoot"
BUS = "resource.kubernetes.io/pciBusID"


def name(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", value),
            "Expected a Kubernetes resource name.")
    return value


def get(*args):
    response = subprocess.run(
        ["kubectl", "get", *args, "--request-timeout=15s", "-o", "json"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=True,
    )
    return json.loads(response.stdout)


def target(ns, pod, container):
    data = get("pod", name(pod), "-n", name(ns))
    meta, spec, status = data["metadata"], data["spec"], data["status"]
    require(meta["namespace"] == ns and meta["name"] == pod and meta.get("uid")
            and not meta.get("deletionTimestamp"), "Expected a current Pod.")
    name(container)
    selected = next((c for c in spec["containers"] if c["name"] == container), None)
    current = next((c for c in status.get("containerStatuses", []) if c["name"] == container), {})
    require(selected and current.get("containerID") and "running" in current.get("state", {}),
            "Select a running regular container.")
    resources = selected.get("resources", {})
    direct = {c["name"]: c.get("resourceClaimName") for c in spec.get("resourceClaims", [])}
    generated = {c["name"]: c.get("resourceClaimName") for c in status.get("resourceClaimStatuses", [])}
    claims = {}
    for ref in resources.get("claims", []):
        alias = ref["name"]
        require(alias in direct, "Missing Pod claim reference.")
        claim = name(direct[alias] or generated.get(alias))
        claims.setdefault(claim, set()).add(ref.get("request", ""))
    requested = {
        key: resources.get("requests", {}).get(key)
        for key in ("vpc.amazonaws.com/efa", "nvidia.com/gpu")
    }
    return meta["uid"], current["containerID"], name(spec["nodeName"]), claims, requested


def allocations(ns, pod, uid, claims):
    devices = set()
    for claim, requests in claims.items():
        data = get("resourceclaim", claim, "-n", ns)
        meta, status = data["metadata"], data.get("status", {})
        require(meta["name"] == claim and meta["namespace"] == ns and not meta.get("deletionTimestamp")
                and any(r.get("uid") == uid and r.get("resource") == "pods" and r.get("name") == pod
                        for r in status.get("reservedFor", [])),
                "Claim is not reserved for the selected Pod.")
        results = status.get("allocation", {}).get("devices", {}).get("results", [])
        assigned = {r["request"].split("/")[0] for r in results}
        require(results and (requests - {""}) <= assigned,
                "Missing allocation for a selected claim request.")
        for allocation in results:
            # firstAvailable labels allocations as request/subrequest.
            if "" in requests or allocation["request"].split("/")[0] in requests:
                devices.add((allocation["driver"], allocation["pool"], allocation["device"]))
    return sorted(devices)


def find_device(items, node, driver, pool, device):
    """Use only a complete latest pool generation with one exact device."""
    group = [s for s in items if s["spec"].get("nodeName") == node
             and s["spec"]["driver"] == driver and s["spec"]["pool"]["name"] == pool]
    if not group:
        return None
    latest = max(s["spec"]["pool"]["generation"] for s in group)
    group = [s for s in group if s["spec"]["pool"]["generation"] == latest]
    if len({s["metadata"]["name"] for s in group}) != len(group) or any(
        s["metadata"].get("deletionTimestamp") or s["spec"]["pool"]["resourceSliceCount"] != len(group)
        for s in group
    ):
        return None
    matches = [d for s in group for d in s["spec"].get("devices", []) if d["name"] == device]
    return matches[0].get("attributes") if len(matches) == 1 else None


def attribute(attrs, *keys):
    values = {attrs[k].get("string") for k in keys if k in attrs}
    return values.pop() if len(values) == 1 else None


def identify(driver, attrs):
    if not attrs:
        return None
    if driver == GPU and attribute(attrs, "type", GPU + "/type") == "gpu":
        kind = "gpu"
        pci = attribute(attrs, BUS)
    elif driver == NET and attribute(attrs, "pciDevice", NET + "/pciDevice") == "Elastic Fabric Adapter (EFA)":
        kind = "efa"
        pci = attribute(attrs, BUS, "pciAddress", NET + "/pciAddress")
    else:
        return None
    root = attribute(attrs, ROOT)
    if not re.fullmatch(r"pci[0-9a-f]{4}:[0-9a-f]{2}", root or ""):
        root = None
    pci = (pci or "").lower()
    if re.fullmatch(r"(?:0000)?[0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]", pci):
        pci = pci[-12:]
    else:
        pci = None
    if root and pci and root[3:7] != pci[:4]:
        return None
    return {"kind": kind, "pci": pci, "pcie_root": root}


def placement(ns, pod, container):
    before = target(ns, pod, container)
    uid, _, node, claims, requested = before
    devices = allocations(ns, pod, uid, claims)
    inventory = {}
    resolved = []
    for driver, pool, device in devices:
        if driver not in (GPU, NET):
            continue
        if driver not in inventory:
            selector = f"spec.nodeName={node},spec.driver={driver}"
            inventory[driver] = get("resourceslices", "--field-selector", selector)["items"]
        attrs = find_device(inventory[driver], node, driver, pool, device)
        info = identify(driver, attrs)
        if info:
            resolved.append(info)
    require(before == target(ns, pod, container), "Pod or container changed. Repeat the inspection.")
    pairs = []
    for i, gpu in enumerate(resolved):
        if gpu["kind"] != "gpu":
            continue
        for j, efa in enumerate(resolved):
            if efa["kind"] != "efa":
                continue
            relation = "unknown"
            if gpu["pcie_root"] and efa["pcie_root"]:
                relation = "same" if gpu["pcie_root"] == efa["pcie_root"] else "different"
            pairs.append({"gpu": i, "efa": j, "pcie_root": relation})
    coverage = "unknown"
    if any(p["pcie_root"] != "unknown" for p in pairs):
        complete = len(resolved) == len(devices) and all(p["pcie_root"] != "unknown" for p in pairs)
        coverage = "complete" if complete else "partial"
    return {
        "schema": "efadump/placement/1", "requests": requested, "claims": len(claims),
        "devices": resolved, "unresolved_devices": len(devices) - len(resolved),
        "pairs": pairs, "dra_root_coverage": coverage, "process_visibility": "unknown",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("namespace", "pod", "container"):
        parser.add_argument("--" + flag, required=True)
    args = parser.parse_args()
    print(json.dumps(placement(args.namespace, args.pod, args.container), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (subprocess.SubprocessError, OSError):
        sys.exit("kubectl get failed. Check the current context, object names and read access.")
    except (TypeError, ValueError, KeyError, AttributeError):
        sys.exit("Unexpected Kubernetes response. Check the Pod and resource.k8s.io/v1 objects.")
