# SPDX-License-Identifier: BSD-2-Clause
"""Offline GPU and EFA placement checks using synthetic Kubernetes responses."""

import copy
import json
import subprocess
import unittest
from unittest.mock import patch

import placement as p


class PlacementTests(unittest.TestCase):
    def setUp(self):
        self.resources = {"claims": [{"name": "pair"}]}
        self.pod = {
            "metadata": {"uid": "private-uid", "name": "worker", "namespace": "training"},
            "spec": {
                "nodeName": "private-node",
                "containers": [
                    {"name": "other", "resources": {"claims": [{"name": "ignore"}]}},
                    {"name": "rank", "resources": self.resources},
                ],
                "resourceClaims": [{"name": "pair", "resourceClaimTemplateName": "aligned"}],
            },
            "status": {
                "containerStatuses": [{"name": "rank", "state": {"running": {}},
                                       "containerID": "private-container-id"}],
                "resourceClaimStatuses": [{"name": "pair", "resourceClaimName": "private-claim"}],
            },
        }
        self.results = [
            {"driver": p.GPU, "pool": "gpu-pool", "request": "gpu/first", "device": "gpu-0"},
            {"driver": p.NET, "pool": "efa-pool", "request": "net", "device": "nic-0"},
        ]
        self.claim = {
            "metadata": {"name": "private-claim", "namespace": "training"},
            "status": {
                "reservedFor": [{"uid": "private-uid", "name": "worker", "resource": "pods"}],
                "allocation": {"devices": {"results": self.results}},
            },
        }
        self.gpu = {"type": {"string": "gpu"}, p.ROOT: {"string": "pci0000:00"},
                    p.BUS: {"string": "00000000:1A:00.0"}}
        self.efa = {"dra.net/pciDevice": {"string": "Elastic Fabric Adapter (EFA)"},
                    "dra.net/pciAddress": {"string": "0000:1a:01.0"},
                    p.ROOT: {"string": "pci0000:00"}, "dra.net/mac": {"string": "private-mac"}}
        self.slices = {}
        for result, attrs in zip(self.results, (self.gpu, self.efa)):
            self.slices[result["driver"]] = [{
                "metadata": {"name": "private-slice"},
                "spec": {
                    "nodeName": "private-node", "driver": result["driver"],
                    "pool": {"name": result["pool"], "resourceSliceCount": 1, "generation": 2},
                    "devices": [{"name": result["device"], "attributes": attrs}],
                },
            }]

    def inspect(self, after=None):
        pods = iter([self.pod, after or self.pod])

        def respond(*args):
            if args == ("pod", "worker", "-n", "training"):
                return next(pods)
            if args == ("node", "private-node"):
                if getattr(self, "deny_node", False):
                    raise subprocess.CalledProcessError(1, ["kubectl"])
                return {"metadata": {"name": "private-node"},
                        "status": {"allocatable": {"vpc.amazonaws.com/efa": "8"}}}
            if args == ("resourceclaim", "private-claim", "-n", "training"):
                return self.claim
            for driver, items in self.slices.items():
                if args == ("resourceslices", "--field-selector", f"spec.nodeName=private-node,spec.driver={driver}"):
                    return {"items": items}
            self.fail(args)

        with patch.object(p, "get", side_effect=respond) as reads:
            report = p.placement("training", "worker", "rank")
            self.calls = reads.call_count
            self.assertNotIn("private-", json.dumps(report))
            return report

    def test_inactive_targets(self):
        for phase, state, code in [
            ("Succeeded", {}, 20), ("Failed", {}, 21), ("Pending", {}, 22),
            ("Running", {"terminated": {"reason": "Completed"}}, 24),
            ("Running", {"terminated": {"reason": "private-status"}}, 25),
            ("Running", {"waiting": {"reason": "private-status"}}, 26),
        ]:
            with self.subTest(phase=phase, state=state):
                self.pod["status"]["phase"] = phase
                self.pod["status"]["containerStatuses"][0]["state"] = state
                with self.assertRaises(p.InactiveTarget) as err:
                    self.inspect()
                self.assertEqual(err.exception.exit_code, code)
                self.assertNotIn("private", str(err.exception))

    def test_completion_during_inspection(self):
        after = copy.deepcopy(self.pod)
        after["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
        after["status"] = {"phase": "Succeeded"}
        with self.assertRaisesRegex(p.InactiveTarget, "completed"):
            self.inspect(after)

    def test_generated_claim(self):
        report = self.inspect()
        self.assertEqual(self.calls, 5)
        self.assertEqual(report["dra_root_coverage"], "complete")
        self.assertEqual(report["process_visibility"], "unknown")
        pair, = report["pairs"]
        self.assertEqual(pair["pcie_root"], "same")
        self.assertEqual(report["devices"][pair["gpu"]]["pci"], "0000:1a:00.0")
        self.assertEqual(report["devices"][pair["efa"]]["pci"], "0000:1a:01.0")
        self.efa[p.ROOT]["string"] = "pci0000:80"
        self.assertEqual(self.inspect()["pairs"][0]["pcie_root"], "different")
        del self.efa[p.ROOT]
        self.assertEqual(self.inspect()["pairs"][0]["pcie_root"], "unknown")

    def test_direct_claim_with_request_filter(self):
        self.pod["spec"]["resourceClaims"] = [{"name": "pair", "resourceClaimName": "private-claim"}]
        del self.pod["status"]["resourceClaimStatuses"]
        self.resources["claims"][0]["request"] = "gpu"
        report = self.inspect()
        self.assertEqual(self.calls, 4)
        self.assertEqual([d["kind"] for d in report["devices"]], ["gpu"])
        self.assertEqual(report["pairs"], [])
        self.resources["claims"][0]["request"] = "unallocated"
        with self.assertRaisesRegex(SystemExit, "Missing allocation"):
            self.inspect()

    def test_device_plugin_counts_only(self):
        self.resources.clear()
        self.resources["requests"] = {"vpc.amazonaws.com/efa": "4", "nvidia.com/gpu": "1", "cpu": "8"}
        report = self.inspect()
        self.assertEqual(self.calls, 3)
        self.assertEqual(report["node_allocatable_efa"], 8)
        self.deny_node = True
        self.assertNotIn("node_allocatable_efa", self.inspect())
        self.assertEqual(report["requests"], {"vpc.amazonaws.com/efa": "4", "nvidia.com/gpu": "1"})
        self.assertEqual(report["dra_root_coverage"], "unknown")
        self.assertFalse(report["devices"])
        self.assertNotIn("dra_net", report)
        self.resources["limits"] = self.resources.pop("requests")
        self.assertEqual(self.inspect()["requests"], report["requests"])

    def efa_inventory(self, allocated, unknown=8):
        devices = self.slices[p.NET][0]["spec"]["devices"]
        devices.clear()
        del self.results[1:]
        for i in range(10):
            attrs = copy.deepcopy(self.efa)
            attrs["dra.net/pciAddress"]["string"] = f"0000:1a:{i+1:02x}.0"
            attrs["dra.net/pciVendor"] = {"string": "Amazon.com, Inc."}
            attrs["dra.net/rdma"] = {"bool": True}
            attrs["dra.net/pciSubsystem"] = {"string": "efa3" if i < 2 else "efa4"}
            if i >= 10 - unknown:
                attrs["dra.net/pciDevice"]["string"] = "unknown"
            devices.append({"name": f"nic-{i}", "attributes": attrs})
            if i < allocated:
                self.results.append({"request": "net", "device": f"nic-{i}", "driver": p.NET,
                                     "pool": "efa-pool"})
        return devices

    def test_efa4_discovery_and_allocation(self):
        for allocated, unknown, unresolved, coverage in (
            (2, 8, 0, "complete"), (10, 8, 8, "partial"), (10, 0, 0, "complete")
        ):
            self.efa_inventory(allocated, unknown)
            self.results.append(self.results[-1])  # Repeated membership counts once.
            report = self.inspect()
            self.assertEqual(self.calls, 5)
            self.assertEqual(report["dra_net"], {"allocated_devices": allocated,
                                                 "published_efa": 10 - unknown, "unknown_efa4": unknown})
            self.assertEqual(report["unresolved_devices"], unresolved)
            self.assertEqual(report["dra_root_coverage"], coverage)
            self.assertEqual(len(report["pairs"]), allocated - unresolved)

    def test_filtered_and_incomplete_inventory(self):
        devices = self.efa_inventory(2)
        del devices[2:]
        self.assertEqual(self.inspect()["dra_net"], {"allocated_devices": 2,
                                                     "published_efa": 2, "unknown_efa4": 0})
        collection = self.slices[p.NET]
        other = copy.deepcopy(collection[0])
        other["spec"]["nodeName"] = "other"
        collection.append(other)
        self.assertEqual(self.inspect()["dra_net"]["published_efa"], 2)
        devices.append(devices[1])
        self.assertIsNone(self.inspect()["dra_net"]["published_efa"])
        del devices[1:]
        self.assertIsNone(self.inspect()["dra_net"]["unknown_efa4"])
        collection[0]["spec"]["pool"]["resourceSliceCount"] = 2
        self.assertIsNone(self.inspect()["dra_net"]["published_efa"])

    def test_unknown_is_not_an_efa(self):
        attrs = self.efa_inventory(2)[2]["attributes"]
        short = {k.split("/")[-1]: v for k, v in attrs.items()}
        self.assertTrue(p.unknown_efa4(short))
        self.assertIsNone(p.identify(p.NET, short))
        for field, value in (("pciVendor", {"string": "other"}), ("pciSubsystem", {"string": "efa3"}),
                             ("pciDevice", {"string": "other"}), ("rdma", {"bool": 1})):
            self.assertFalse(p.unknown_efa4(dict(short, **{field: value})))
            self.assertFalse(p.unknown_efa4(dict(attrs, **{field: value})))

    def test_reservation_and_identity(self):
        after = copy.deepcopy(self.pod)
        after["status"]["containerStatuses"][0]["containerID"] = "restarted"
        with self.assertRaisesRegex(SystemExit, "changed"):
            self.inspect(after)
        self.claim["status"]["reservedFor"][0]["uid"] = "previous-pod"
        with self.assertRaisesRegex(SystemExit, "reserved"):
            self.inspect()

    def test_driver_alone_cannot_identify_devices(self):
        self.efa["dra.net/pciDevice"]["string"] = "other network adapter"
        self.gpu["type"]["string"] = "vfio"
        report = self.inspect()
        self.assertFalse(report["pairs"])
        self.assertEqual(report["unresolved_devices"], 2)

    def test_pool_updates(self):
        pool = self.slices[p.NET]
        old = copy.deepcopy(pool[0])
        old["spec"]["pool"]["generation"] = 1
        old["spec"]["devices"][0]["attributes"][p.ROOT]["string"] = "pci0000:80"
        pool.append(old)
        self.assertEqual(self.inspect()["pairs"][0]["pcie_root"], "same")
        pool[0]["spec"]["pool"]["resourceSliceCount"] = 2
        self.assertFalse(self.inspect()["pairs"])
        second = copy.deepcopy(pool[0])
        second["metadata"]["name"] = "another-slice"
        pool.append(second)
        self.assertFalse(self.inspect()["pairs"])
        second["spec"]["devices"] = []
        self.assertEqual(self.inspect()["dra_root_coverage"], "complete")
        pool[0]["spec"]["nodeName"] = "wrong-node"
        self.assertFalse(self.inspect()["pairs"])

    def test_partial_allocation(self):
        self.results.append(dict(self.results[1], device="missing"))
        report = self.inspect()
        self.assertEqual(report["unresolved_devices"], 1)
        self.assertEqual(report["dra_root_coverage"], "partial")
        self.assertEqual(self.calls, 5)

    def test_read_only(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"{}")) as run:
            p.get("pod", "worker", "-n", "training")
            self.assertEqual(run.call_args.args[0][:2], ["kubectl", "get"])
            with self.assertRaises(SystemExit):
                p.target("training", "--unexpected", "rank")
            self.assertEqual(run.call_count, 1)

    def test_multi_device_placement(self):
        self.results.clear()
        for driver, count, attrs in [(p.GPU, 8, self.gpu), (p.NET, 32, self.efa)]:
            spec = self.slices[driver][0]["spec"]
            spec["devices"].clear()
            for i in range(count):
                index, slot = (i, 0) if driver == p.GPU else (i // 4, i % 4 + 1)
                device = f"private-device-{i}"
                bus = index * 16
                values = copy.deepcopy(attrs)
                values[p.ROOT]["string"] = f"pci0000:{bus:02x}"
                key = p.BUS if driver == p.GPU else "dra.net/pciAddress"
                values[key]["string"] = f"0000:{bus+1:02x}:{slot:02x}.0"
                spec["devices"].append({"name": device, "attributes": values})
                self.results.append({"driver": driver, "pool": spec["pool"]["name"],
                                     "device": device, "request": "gpu" if driver == p.GPU else "net"})
        report = self.inspect()
        self.assertEqual(self.calls, 5)
        self.assertEqual(len(report["pairs"]), 256)
        self.assertEqual(sum(pair["pcie_root"] == "same" for pair in report["pairs"]), 32)
        self.assertEqual(report["dra_root_coverage"], "complete")
