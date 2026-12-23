# SPDX-License-Identifier: BSD-2-Clause
"""Inspect GPU and EFA placement for one running container using kubectl get."""

import argparse
import json
import re
import subprocess
import sys


GPU = "gpu.nvidia.com"
NET = "dra.net"
ROOT = "resource.kubernetes.io/pcieRoot"
BUS = "resource.kubernetes.io/pciBusID"


class InactiveTarget(SystemExit):
    """Stable exit codes let the Go CLI explain failures without forwarding stderr."""

    def __init__(self, code, message):
        super().__init__(message)
        self.exit_code = code


def require(ok, message):
    if not ok:
        raise SystemExit(message)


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
    require(meta["namespace"] == ns and meta["name"] == pod and meta.get("uid"), "Expected a current Pod.")
    name(container)
    selected = next((c for c in spec["containers"] if c["name"] == container), None)
    current = next((c for c in status.get("containerStatuses", []) if c["name"] == container), {})
    # These codes are consumed by livePlacement in internal/placement.
    phase = status.get("phase")
    if phase in ("Succeeded", "Completed"):
        raise InactiveTarget(20, "Pod completed (Succeeded). Inspect a running Pod or use a saved snapshot.")
    if phase == "Failed":
        raise InactiveTarget(21, "Pod failed. Inspect a running Pod or use a saved snapshot.")
    require(not meta.get("deletionTimestamp"), "Expected a current Pod.")
    if phase == "Pending":
        raise InactiveTarget(22, "Pod is Pending. Wait for the selected container to start.")
    if not selected:
        raise InactiveTarget(23, "The selected regular container is absent from the Pod spec.")
    state = current.get("state", {})
    if "terminated" in state:
        if state["terminated"].get("reason") == "Completed":
            raise InactiveTarget(24, "The selected container completed. Inspect it while running.")
        raise InactiveTarget(25, "The selected container terminated. Inspect it while running.")
    if not current.get("containerID") or "running" not in state:
        raise InactiveTarget(26, "The selected container is not running. Wait for it to start.")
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
        key: resources.get("requests", {}).get(key, resources.get("limits", {}).get(key))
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


def pool_devices(items, node, driver, pool):
    """Use the latest generation only when every slice is present exactly once."""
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
    devices = {}
    for item in group:
        for device in item["spec"].get("devices", []):
            if device["name"] in devices:
                return None
            devices[device["name"]] = device.get("attributes") or {}
    return devices


def inventory(items, node, driver):
    pools = {s["spec"]["pool"]["name"] for s in items
             if s["spec"].get("nodeName") == node and s["spec"]["driver"] == driver}
    return {pool: pool_devices(items, node, driver, pool) for pool in pools}


def attribute(attrs, *keys):
    values = {attrs[k].get("string") for k in keys if k in attrs}
    return values.pop() if len(values) == 1 else None


def unknown_efa4(attrs):
    """Recognize the DRANET #444 signature without promoting it to a named EFA."""
    def value(field):
        return attribute(attrs, field, NET + "/" + field)

    rdma = [attrs[k].get("bool") for k in ("rdma", NET + "/rdma") if k in attrs]
    return (value("pciDevice") == "unknown" and value("pciVendor") == "Amazon.com, Inc."
            and value("pciSubsystem") == "efa4" and bool(rdma) and all(v is True for v in rdma))


def network_counts(pools, devices):
    assigned = [(pool, device) for driver, pool, device in devices if driver == NET]
    result = {"allocated_devices": len(assigned), "published_efa": None, "unknown_efa4": None}
    # A missing pool can be a stale claim. Do not publish a misleading total.
    if any(v is None for v in pools.values()) or any(device not in pools.get(pool, {})
                                                     for pool, device in assigned):
        return result
    attrs = [a for by_name in pools.values() for a in by_name.values()]
    result["published_efa"] = sum(identify(NET, a) is not None for a in attrs)
    result["unknown_efa4"] = sum(unknown_efa4(a) for a in attrs)
    return result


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


def node_efa_capacity(node):
    """Read only advertised capacity. RBAC may exclude Node objects."""
    try:
        data = get("node", node)
        if data.get("metadata", {}).get("name") != node:
            return None
        alloc = data["status"]["allocatable"]
        value = str(alloc.get("vpc.amazonaws.com/efa", "0"))
        if re.fullmatch(r"[0-9]{1,9}", value):
            return int(value)
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError, KeyError, TypeError):
        pass
    return None


def placement(ns, pod, container):
    before = target(ns, pod, container)
    uid, _, node, claims, requested = before
    devices = allocations(ns, pod, uid, claims)
    by_driver = {}
    resolved = []
    for driver, pool, device in devices:
        if driver not in (GPU, NET):
            continue
        if driver not in by_driver:
            selector = f"spec.nodeName={node},spec.driver={driver}"
            items = get("resourceslices", "--field-selector", selector)["items"]
            by_driver[driver] = inventory(items, node, driver)
        attrs = (by_driver[driver].get(pool) or {}).get(device)
        info = identify(driver, attrs)
        if info:
            resolved.append(info)
    capacity = None
    if requested.get("vpc.amazonaws.com/efa") is not None and NET not in by_driver:
        capacity = node_efa_capacity(node)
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
    report = {
        "schema": "efadump/placement/1", "requests": requested, "claims": len(claims),
        "devices": resolved, "unresolved_devices": len(devices) - len(resolved),
        "pairs": pairs, "dra_root_coverage": coverage, "process_visibility": "unknown",
    }
    if capacity is not None:
        report["node_allocatable_efa"] = capacity
    if NET in by_driver:
        report["dra_net"] = network_counts(by_driver[NET], devices)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("namespace", "pod", "container"):
        parser.add_argument("--" + flag, required=True)
    args = parser.parse_args()
    print(json.dumps(placement(args.namespace, args.pod, args.container), indent=2))


if __name__ == "__main__":
    try:
        main()
    except InactiveTarget as exc:
        print(exc, file=sys.stderr)
        sys.exit(exc.exit_code)
    except (subprocess.SubprocessError, OSError):
        sys.exit("kubectl get failed. Check the current context, object names and read access.")
    except (TypeError, ValueError, KeyError, AttributeError):
        sys.exit("Unexpected Kubernetes response. Check the Pod and resource.k8s.io/v1 objects.")
