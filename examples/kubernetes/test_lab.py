# SPDX-License-Identifier: BSD-2-Clause
"""Offline checks. No credentials, cluster, binaries or hardware required."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import lab
import report


class PodTests(unittest.TestCase):
    @patch.object(lab, "kubectl")
    @patch.object(sys, "argv", ["lab.py", "render"])
    def test_render_without_cluster(self, kubectl):
        env = {"NS": "efa-test", "NODE_A": "worker-a", "IMAGE": "example.com/lab:1"}
        with patch.dict(os.environ, env, clear=True), redirect_stdout(io.StringIO()) as output:
            lab.main()
        kubectl.assert_not_called()
        (pod,) = json.loads(output.getvalue())["items"]
        self.assertEqual(pod["metadata"]["namespace"], "efa-test")
        spec = pod["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertFalse(spec.get("hostPID"))
        self.assertFalse(spec.get("hostNetwork"))
        self.assertTrue(all("emptyDir" in v for v in spec["volumes"]))
        (container,) = spec["containers"]
        self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
        self.assertTrue(spec["securityContext"]["runAsNonRoot"])
        for key in ("requests", "limits"):
            resources = container["resources"][key]
            self.assertEqual(resources["vpc.amazonaws.com/efa"], "1")
            self.assertNotIn("nvidia.com/gpu", resources)
            self.assertEqual(resources["hugepages-2Mi"], "512Mi")
        self.assertNotIn("resourceClaims", spec)

    def test_dra_distinct_nodes(self):
        cls = "efa.networking.k8s.aws"
        template, a, b = lab.manifest("lab", ["a", "b"], "img", cls, "1Gi", "gpu=true")["items"]
        self.assertEqual(template["kind"], "ResourceClaimTemplate")
        (device,) = template["spec"]["spec"]["devices"]["requests"]
        self.assertEqual(device["exactly"], {"deviceClassName": cls, "count": 1})
        for pod, node in [(a, "a"), (b, "b")]:
            spec = pod["spec"]
            affinity = spec["affinity"]["nodeAffinity"][
                "requiredDuringSchedulingIgnoredDuringExecution"
            ]
            (match,) = affinity["nodeSelectorTerms"][0]["matchFields"]
            self.assertEqual(match, {"key": "metadata.name", "operator": "In", "values": [node]})
            (claim,) = spec["resourceClaims"]
            self.assertEqual(claim["resourceClaimTemplateName"], template["metadata"]["name"])
            resources = spec["containers"][0]["resources"]
            self.assertEqual(resources["claims"], [{"name": claim["name"]}])
            self.assertEqual(resources["limits"]["hugepages-2Mi"], "1Gi")
            self.assertEqual(spec["tolerations"][0]["effect"], "NoSchedule")
            for key in ("requests", "limits"):
                self.assertNotIn("vpc.amazonaws.com/efa", resources[key])

    def test_invalid_placement(self):
        with self.assertRaisesRegex(SystemExit, "distinct"):
            lab.manifest("lab", ["same", "same"], "img")
        for size in ("0Mi", "3Mi", "512MB"):
            with self.assertRaisesRegex(SystemExit, "HUGEPAGES"):
                lab.manifest("lab", ["a"], "img", huge=size)

    def test_shell_syntax(self):
        for command in (lab.ENTRY, lab.STAGE, lab.TRACE, lab.TARGET, lab.TRIGGER):
            subprocess.run(["bash", "-n", "-c", command], check=True)

    def test_wrong_pod_is_rejected(self):
        with patch.object(lab, "kubectl") as kubectl:
            kubectl.return_value.stdout = b'{"metadata":{"labels":{}}}'
            with self.assertRaisesRegex(SystemExit, "not a lab Pod"):
                lab.inspect_pod("a")


@patch.dict(os.environ, {"NS": "lab", "NODE_A": "worker-a", "IMAGE": "img"}, clear=True)
class AllocationTests(unittest.TestCase):
    def pod(self, cls=""):
        pod = lab.manifest("lab", ["worker-a"], "img", cls)["items"][-1]
        pod["metadata"]["uid"] = "pod-id"
        pod["spec"]["nodeName"] = "worker-a"
        pod["status"] = {
            "containerStatuses": [{"name": "lab", "ready": True, "containerID": "containerd://" + "a" * 64}],
            "resourceClaimStatuses": [{"name": "efa", "resourceClaimName": "efa-generated"}],
        }
        return pod

    def preflight(self, *objects):
        responses = [subprocess.CompletedProcess([], 0, json.dumps(x).encode()) for x in objects]
        with patch.object(lab, "kubectl", side_effect=responses) as get, redirect_stdout(io.StringIO()) as out:
            lab.preflight("a")
        if len(objects) == 3:
            self.assertEqual(get.call_args_list[1].args, ("get", "resourceclaim", "efa-generated", "-o", "json"))
        return out.getvalue()

    def test_plugin_preflight(self):
        pod = self.pod()
        self.assertIn("one EFA requested", self.preflight(pod, pod))
        pod["spec"]["containers"][0]["resources"]["limits"].clear()
        with self.assertRaisesRegex(SystemExit, "device plugin"):
            self.preflight(pod)

    def test_dra_preflight(self):
        cls = os.environ["EFA_CLASS"] = "efa.networking.k8s.aws"
        pod = self.pod(cls)
        spec = lab.manifest("lab", ["worker-a"], "img", cls)["items"][0]["spec"]["spec"]
        device = {"request": "efa", "driver": "dra.net", "device": "efa0"}
        claim = {"spec": spec, "status": {
            "reservedFor": [{"uid": "pod-id"}],
            "allocation": {"devices": {"results": [device]}},
        }}
        self.assertIn("one EFA allocated", self.preflight(pod, claim, pod))
        with patch.dict(device, driver="other"), self.assertRaisesRegex(SystemExit, "DRANET"):
            self.preflight(pod, claim)
        with patch.dict(claim["status"], reservedFor=[]), self.assertRaisesRegex(SystemExit, "reserved"):
            self.preflight(pod, claim)
        os.environ["EFA_CLASS"] = "wrong"
        with self.assertRaisesRegex(SystemExit, "device class"):
            self.preflight(pod, claim)

    def test_replaced_target(self):
        other = self.pod()
        other["metadata"]["uid"] = "new"
        with self.assertRaisesRegex(SystemExit, "changed"):
            self.preflight(self.pod(), other)
        os.environ["CID"] = "b" * 64
        with patch.object(lab, "kubectl") as kube, patch.object(lab, "remote") as execute:
            kube.return_value.stdout = json.dumps(other)
            with patch.object(sys, "argv", ["lab.py", "trigger"]), self.assertRaisesRegex(SystemExit, "changed"):
                lab.main()
            execute.assert_not_called()


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.mrs = [
            {"source": "hook", "provider": "efa", "pid": 101, "op": "MR", "status": "ok", "bytes": size}
            for size in [65536, 1048576, 4194304] * 3
        ]
        self.traffic = [
            {
                "source": "hook",
                "provider": "efa",
                "pid": 102,
                "op": op,
                "status": "accepted",
                "bytes": 4096,
            }
            for op in ["SEND", "RECV"] * 16
        ]

    def test_complete_runs(self):
        with redirect_stdout(io.StringIO()):
            lab.check(self.mrs, "mr")
            lab.check(self.traffic, "server")
            lab.check(self.traffic + [self.traffic[1]], "client")

    def test_incomplete_or_unrelated_events(self):
        for changes in (
            {"provider": "sockets"},
            {"source": "ofi"},
            {"synthetic": True},
            {"incomplete": True},
            {"pid": 999},
            {"status": "error"},
            {"bytes": 1},
        ):
            with self.subTest(changes=changes), self.assertRaises(SystemExit):
                lab.check([dict(self.mrs[0], **changes)] + self.mrs[1:], "mr")
        with self.assertRaises(SystemExit):
            lab.check(self.traffic[:-1], "client")
        with self.assertRaises(SystemExit):
            lab.check(self.mrs[::-1], "mr")
        with self.assertRaises(SystemExit):
            lab.check([], "server")

    def test_private_issue_draft(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(subprocess, "run") as replay:
            path = Path(directory) / "private.pcapng"
            path.touch()
            replay.return_value.returncode = 0
            replay.return_value.stdout = b"".join(
                json.dumps(dict(e, pid=123456, extra="secret")).encode() + b"\n" for e in self.mrs
            )
            with redirect_stdout(io.StringIO()) as out:
                report.report(mr=path)
            self.assertIn("MR hook | Pass | 9 MR", out.getvalue())
            self.assertNotRegex(out.getvalue(), "123456|secret|private")
            with self.assertRaisesRegex(SystemExit, "separate"):
                report.report(server=path, client=path)
            replay.return_value.stdout = b'{"synthetic":true}\n'
            with self.assertRaisesRegex(SystemExit, "Synthetic"):
                report.report(mr=path)

    def test_driver_report(self):
        log = [
            "tracing host pid=123456 layer=driver duration=2m0s UTC",
            "private path or log line",
            "ring_dropped=0 map_failures=0 orphan_exits=0 bad_metadata=0 stale_calls=0",
            "events=4 shown=4 retry=0 errors=0 incomplete=0",
            "mr_registered=2 mr_paired=2 mr_unpaired=0 mr_unmatched_close=0 "
            "mr_untagged=0 mr_ambiguous=0 mr_overflow=0 mr_peak=1 mr_max_ns=1000",
        ]
        result, evidence = report.driver_result(log)
        self.assertEqual(result, "Pass")
        self.assertNotRegex(evidence, "private|123456|mr_max_ns")
        self.assertEqual(report.driver_result(log[:-1])[0], "Inconclusive")
        for count, want in (("unknown", "Inconclusive"), ("1", "Fail")):
            lines = [line.replace("ring_dropped=0", "ring_dropped=" + count) for line in log]
            self.assertEqual(report.driver_result(lines)[0], want)
        with self.assertRaises(SystemExit):
            report.driver_result(log + log)

    def test_driver_exit_evidence(self):
        summary = [
            "tracing host pid=123456 layer=driver duration=2m0s UTC",
            "ring_dropped=0 map_failures=0 orphan_exits=0 bad_metadata=0 stale_calls=0",
            "mr_registered=1 mr_paired=1 mr_unpaired=0 mr_unmatched_close=0 "
            "mr_untagged=0 mr_ambiguous=0 mr_overflow=0",
            "events=2 shown=2 retry=0 errors=0 incomplete=0",
        ]
        self.assertIn("Legacy summary", report.driver_result(summary)[1])
        result, text = report.driver_result(summary + ["efadump: private file write failed"])
        self.assertEqual(result, "Fail")
        self.assertNotIn("private", text)
        partial = summary[:-1] + [summary[-1].replace("shown=2", "shown=1")]
        self.assertEqual(report.driver_result(partial)[0], "Inconclusive")
        wrapped = ["lab_driver=1"] + summary
        for extra, expected in [
            ([], "Inconclusive"),
            (["capture_exit=1"], "Fail"),
            (["capture_exit=0"], "Inconclusive"),
            (["capture_exit=0", "replay_exit=1 replay_events=2"], "Fail"),
            (["capture_exit=0", "replay_exit=0 replay_events=1"], "Inconclusive"),
            (["capture_exit=0", "replay_exit=0 replay_events=2"], "Pass"),
        ]:
            with self.subTest(extra=extra):
                self.assertEqual(report.driver_result(wrapped + extra)[0], expected)
