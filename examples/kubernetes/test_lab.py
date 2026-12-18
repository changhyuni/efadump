# SPDX-License-Identifier: BSD-2-Clause
"""Offline checks. No credentials, cluster, binaries or hardware required."""

import io
import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import lab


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
        for command in (lab.ENTRY, lab.STAGE, lab.TRACE):
            subprocess.run(["bash", "-n", "-c", command], check=True)

    def test_wrong_pod_is_rejected(self):
        with patch.object(lab, "kubectl") as kubectl:
            kubectl.return_value.stdout = b'{"metadata":{"labels":{}}}'
            with self.assertRaisesRegex(SystemExit, "not a lab Pod"):
                lab.inspect_pod("a")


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
