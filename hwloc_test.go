// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func topologyFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("examples", "efa-topology", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestNCCLTopologyReplay(t *testing.T) {
	for _, tc := range []struct {
		file, finding, protocol, init string
		fallback                      bool
	}{
		{"failed.txt", "invalid_topology", "rdma", "failed", false},
		{"fallback.txt", "efa_sendrecv_fallback", "sendrecv", "unknown", true},
		{"rdma.txt", "efa_selected", "rdma", "complete", false},
	} {
		data := topologyFixture(t, tc.file)
		out, _ := cli(t, data, "explain", "nccl", "--expect-efa", "32", "--json")
		var r ncclReport
		if json.Unmarshal([]byte(out), &r) != nil || r.Finding != tc.finding || r.Protocol != tc.protocol ||
			r.Initialization != tc.init || r.NICCheck != "met" || r.Expected != 32 || r.Fallback != tc.fallback ||
			r.NICs == nil || *r.NICs != 32 || r.Provider != "efa" || (r.Fallback && r.Fabric != "efa") {
			t.Fatal(out)
		}
		if tc.file != "rdma.txt" && (r.GroupSize == nil || *r.GroupSize != 0 || !strings.Contains(r.Check, "hwloc")) {
			t.Fatal(out)
		}
	}
}

func TestNCCLRetryBoundaries(t *testing.T) {
	const warning = "NCCL WARN NET/OFI Unexpected topo group size of 0\n"
	const retry = "NCCL INFO NET/OFI Selected provider is efa, fabric is efa (found 32 nics)\n"
	const send = "NCCL INFO NET/OFI Using transport protocol SENDRECV\n"
	const complete = "NCCL INFO comm 0xface - Init COMPLETE\n"
	const failed = selection + warning
	const fallback = failed + retry + send + network
	for _, tc := range []struct{ input, finding string }{
		{retry + send + network, "efa_selected"},
		{selection + retry + send + network, "conflicting_evidence"},
		{warning + selection + retry + send + network, "conflicting_evidence"},
		{failed + retry + network, "conflicting_evidence"},
		{failed + retry + send, "conflicting_evidence"},
		{failed + retry + network + send, "conflicting_evidence"},
		{failed + retry + send + warning + network, "conflicting_evidence"},
		{failed + retry + network + send + network, "conflicting_evidence"},
		{failed + retry + send + "NCCL INFO Using network Socket\n", "conflicting_evidence"},
		{failed + strings.Replace(retry, "32", "2", 1) + send + network, "conflicting_evidence"},
		{failed + "NCCL WARN NET/OFI Initializing plugin failed\n" + retry + send + network, "conflicting_evidence"},
		{fallback + complete, "efa_sendrecv_fallback"},
		{fallback + complete + "NCCL WARN [Proxy Service 0] Failed to execute operation Connect from rank 0\n", "efa_connect_failed"},
	} {
		rows, err := ncclReports(strings.NewReader(tc.input))
		if err != nil || len(rows) != 1 || rows[0].Finding != tc.finding {
			t.Fatalf("%s: %s %v", tc.finding, tc.input, err)
		}
		if strings.Contains(tc.input, complete) && (rows[0].Initialization != "complete" || !rows[0].Fallback) {
			t.Fatal(rows[0])
		}
	}
	for _, split := range []string{"NCCL INFO NET/OFI Initializing aws-ofi-nccl 1.18\n", "NCCL INFO comm 0x2 - Init START\n"} {
		rows, err := ncclReports(strings.NewReader(failed + split + retry + send + network))
		if err != nil || len(rows) != 2 || rows[0].Finding != "invalid_topology" || rows[1].Finding != "efa_selected" || rows[1].Fallback {
			t.Fatal(rows, err)
		}
	}
}

func TestNCCLExpectedCount(t *testing.T) {
	const a = "private-a:45:99 [0] "
	const b = "private-b:45:99 [0] "
	data := []byte(a + selection + b + strings.Replace(selection, "32", "2", 1) + b + network + a + network)
	out, _ := cli(t, data, "explain", "nccl", "--expect-efa", "32")
	if strings.Count(out, "nic_check=met") != 1 || strings.Count(out, "efa_nic_shortfall") != 1 ||
		!strings.Contains(out, "nic_check=below_expected") || strings.Contains(out, "private") {
		t.Fatal(out)
	}
	for _, in := range []string{network, "NCCL INFO NET/OFI Selected provider is tcp (found 32 nics)\n" + network, selection + strings.Replace(selection, "32", "1", 1)} {
		out, _ = cli(t, []byte(in), "explain", "nccl", "--expect-efa", "32")
		if !strings.Contains(out, "nic_check=unknown") {
			t.Fatal(out)
		}
	}
}

func TestNCCLFrameworkExports(t *testing.T) {
	data := topologyFixture(t, "failed.txt")
	for _, tc := range []struct {
		source     string
		init, load bool
	}{
		{`int hwloc_topology_init(void){return 0;}
		  int hwloc_topology_load(void){return 0;}`, true, true},
		{`__attribute__((weak)) int hwloc_topology_init(void){return 0;}
		  __attribute__((visibility("hidden"))) int hwloc_topology_load(void){return 0;}`, true, false},
		{`extern int hwloc_topology_init(void);
		  int call(void){return hwloc_topology_init();}
		  int hwloc_topology_load_other(void){return 0;}`, false, false},
	} {
		path := filepath.Join(t.TempDir(), "private-framework.so")
		cmd := exec.Command("cc", "-shared", "-fPIC", "-x", "c", "-", "-o", path)
		cmd.Stdin = strings.NewReader(tc.source)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		out, _ := cli(t, data, "explain", "nccl", "--framework", path, "--json")
		var row ncclReport
		if json.Unmarshal([]byte(out), &row) != nil || row.Framework == nil || row.Framework.Init != tc.init ||
			row.Framework.Load != tc.load || strings.Contains(out, "private") || row.Finding != "invalid_topology" ||
			strings.Contains(row.Check, "exports hwloc") != (tc.init || tc.load) {
			t.Fatal(out)
		}
	}
	for _, args := range [][]string{{"--framework", "private-absent"}, {"--framework", "README.md"}, {"--expect-efa", "0"}, {"--expect-efa", "-3"}} {
		var out, log bytes.Buffer
		err := run(context.Background(), append([]string{"explain", "nccl"}, args...), bytes.NewReader(data), &out, &log)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error()+log.String(), "private") {
			t.Fatal(err, out.String())
		}
	}
}
