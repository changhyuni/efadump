// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	netMissing = "NCCL INFO NET/Plugin: No plugin found (libnccl-net.so)\n"
	netSocket  = "NCCL INFO Using network Socket\n"
	viaSocket  = "NCCL INFO Channel 00/0 : 0[0] -> 8[0] [send] via NET/Socket/0\n"
	iface      = "NCCL INFO NET/Socket : Using [0]eth0:private-address<0>\n"
	ofiFailed  = "NCCL WARN NET/OFI aws-ofi-nccl initialization failed\n"
	cqFailed   = "NCCL WARN NET/OFI Couldn't open CQ. RC: -22, ERROR: private-detail\n"
	commDone   = "NCCL INFO comm 0x42 rank 0 - Init COMPLETE\n"
)

func socketFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("examples", "efa-socket", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestNCCLNetworkPluginSignals(t *testing.T) {
	for _, tc := range []struct{ input, plugin, finding string }{
		{netMissing + iface, "not_found", "net_plugin_not_found"},
		{"NCCL INFO NET/Plugin : No plugin found (libnccl-net.so), using internal implementation\n" + netSocket, "not_found", "socket_selected"},
		{"NCCL INFO NET/Plugin: Could not find: private-path libnccl-net-aws-ofi.so\n", "not_found", "net_plugin_not_found"},
		{"NCCL INFO NET/Plugin: Plugin load returned 2 : private-detail\n", "load_error", "net_plugin_load_error"},
		{"NCCL INFO NET/Plugin: /private-image.so: undefined symbol: private-symbol\n", "load_error", "net_plugin_load_error"},
		{"NCCL INFO External network plugin /private-image.so is unsupported\n", "unsupported", "net_plugin_unsupported"},
		{"NCCL INFO NET/Plugin: Failed to find ncclNetPlugin symbol (>= v5).\n", "unsupported", "net_plugin_unsupported"},
		{"NCCL INFO NET/Plugin: Failed to find ncclNetPlugin_v9 symbol.\n", "", "insufficient_evidence"},
		{"NCCL INFO NET/Plugin: Failed to find ncclCollNetPlugin symbol (>= v5).\n", "", "insufficient_evidence"},
		{"NCCL INFO TUNER/Plugin: Could not find: private.so\n" + iface, "", "insufficient_evidence"},
		{netMissing + "NCCL INFO NET/Plugin: Loaded net plugin Libfabric (v8)\n" + selection + network, "loaded", "efa_selected"},
		{"NCCL INFO Successfully loaded external network plugin private-path\n" + netMissing + netSocket, "loaded", "socket_selected"},
		{netMissing + "NCCL INFO NET/Plugin: Using internal network plugin.\n" + netSocket, "not_found", "socket_selected"},
		{"NCCL INFO NET/Plugin: Using internal network plugin.\n" + iface, "internal", "insufficient_evidence"},
	} {
		out, log := cli(t, []byte(tc.input), "explain", "nccl", "--json")
		var row ncclReport
		if json.Unmarshal([]byte(out), &row) != nil || row.Finding != tc.finding || row.NetPlugin != tc.plugin {
			t.Fatal(tc, out)
		}
		human, _ := cli(t, []byte(tc.input), "explain", "nccl")
		if strings.Contains(human+out+log, "private") {
			t.Fatal("raw plugin diagnostic leaked")
		}
	}
}

func TestNCCLSocketSelectionEvidence(t *testing.T) {
	for _, tc := range []struct{ input, want, net string }{
		{"NCCL INFO Bootstrap : Using eth0\n" + iface, "insufficient_evidence", "unknown"},
		{iface + selection + network, "efa_selected", "libfabric"},
		{selection + "NCCL INFO Using network AWS Libfabric/v8\n", "efa_selected", "libfabric"},
		{selection + "NCCL INFO Using network AWS Libfabric-extra\n", "insufficient_evidence", "unknown"},
		{viaSocket, "socket_channel", "unknown"},
		{strings.Replace(viaSocket, "Socket/0", "SocketBackup/0", 1), "insufficient_evidence", "unknown"},
		{strings.Replace(viaSocket, "Channel", "Bootstrap", 1), "insufficient_evidence", "unknown"},
		{selection + network + viaSocket, "conflicting_evidence", "libfabric"},
		{selection + netSocket + viaSocket, "socket_selected", "socket"},
		{selection + ofiFailed, "ofi_init_failed", "unknown"},
		{selection + cqFailed + ofiFailed + netSocket, "socket_selected", "socket"},
		{"NCCL INFO NCCL_NET set by environment to Socket.\n", "insufficient_evidence", "unknown"},
	} {
		rows, err := ncclReports(strings.NewReader(tc.input))
		if err != nil || len(rows) != 1 || rows[0].Finding != tc.want || rows[0].Network != tc.net {
			t.Fatalf("%s %v %+v", tc.input, err, rows)
		}
	}
	human, _ := cli(t, []byte("NCCL INFO NCCL_NET set by environment to Socket\n"+netSocket), "explain", "nccl")
	if !strings.Contains(human, "socket_forced=true") || !strings.Contains(human, "NCCL_NET explicitly") {
		t.Fatal(human)
	}
}

func TestNCCLPluginFailureIsNotCommunicatorFailure(t *testing.T) {
	for _, failure := range []string{ofiFailed, "NCCL WARN NET/OFI Initializing plugin failed\n", "NCCL WARN NET/OFI Caught exception in plugin init: private\n"} {
		input := selection + cqFailed + failure + iface + netSocket + "NCCL INFO comm 0x42 rank 0 - Init START\n" + viaSocket + commDone
		rows, err := ncclReports(strings.NewReader(input))
		if err != nil || len(rows) != 1 {
			t.Fatal(err, len(rows))
		}
		r := rows[0]
		if !r.SocketInterface || !r.SocketChannel || r.Finding != "socket_selected" || r.Initialization != "complete" || r.OFIFailure != "cq_open" || !strings.Contains(r.Check, "completion queue") {
			t.Fatal(r)
		}
		out, log := cli(t, []byte(input), "explain", "nccl", "--json")
		if strings.Contains(out+log, "private") {
			t.Fatal(out)
		}
	}
}

func TestNCCLTransportIsolation(t *testing.T) {
	const a = "private-a:2:3 [0] "
	const b = "private-b:2:3 [0] "
	data := a + selection + b + netMissing + a + network + b + iface + a + commDone + b + netSocket + b + commDone + a + netMissing + a + netSocket + b + selection + b + network
	rows, err := ncclReports(strings.NewReader(data))
	if err != nil || len(rows) != 4 {
		t.Fatal(err, len(rows))
	}
	for i, want := range []string{"efa_selected", "socket_selected", "socket_selected", "efa_selected"} {
		r := rows[i]
		if r.Stream != 1+i%2 || r.Attempt != 1+i/2 || r.Finding != want || (r.NetPlugin == "not_found") != (want == "socket_selected") || r.SocketInterface != (i == 1) {
			t.Fatal(i, r)
		}
	}
	sum := summarizeNCCL(rows)
	if sum.Streams != 2 || sum.Attempts != 4 || sum.Socket != 2 || sum.EFA != 2 || sum.Failed != 2 {
		t.Fatal(sum)
	}
}

func TestNCCLSummaryAndGate(t *testing.T) {
	for _, tc := range []struct {
		file                                   string
		attempts, efa, socket, unknown, failed int
	}{
		{"lookup", 1, 0, 0, 1, 1}, {"mixed", 2, 1, 1, 0, 1}, {"recovered", 2, 2, 0, 0, 0},
	} {
		data := socketFixture(t, tc.file)
		raw, _ := cli(t, data, "explain", "nccl", "--summary", "--json")
		var s ncclSummary
		if json.Unmarshal([]byte(raw), &s) != nil || s.Attempts != tc.attempts || s.Streams != tc.attempts || s.EFA != tc.efa || s.Socket != tc.socket || s.Unconfirmed != tc.unknown || s.Failed != tc.failed || s.Other != 0 {
			t.Fatal(raw)
		}
		if tc.file == "mixed" && (s.OFIFailures["cq_open"] != 1 || s.Findings["socket_selected"] != 1) {
			t.Fatal(raw)
		}
		var out bytes.Buffer
		err := run(context.Background(), []string{"explain", "nccl", "--summary", "--json", "--require-efa"}, bytes.NewReader(data), &out, io.Discard)
		if (tc.failed == 0 && err != nil) || (tc.failed != 0 && !errors.Is(err, errRequireEFA)) || out.String() != raw {
			t.Fatal(err, out.String())
		}
	}
}

func TestNCCLRequireEFA(t *testing.T) {
	for _, tc := range []struct {
		input string
		pass  bool
	}{
		{selection + network, true},
		{string(topologyFixture(t, "fallback.txt")), true},
		{network, false},
		{selection, false},
		{"NCCL INFO NET/OFI Selected provider is efa\n" + network, false},
		{strings.Replace(selection, "32", "2", 1) + network, false},
		{selection + network + viaSocket, false},
		{selection + network + commDone + netSocket, false},
		{string(socketFixture(t, "mixed")), false},
		{"NCCL INFO Using network IB\n", false},
		{selection + network + "NCCL WARN NET/OFI Operation with NULL context completed with error\n", false},
	} {
		var out bytes.Buffer
		err := run(context.Background(), []string{"explain", "nccl", "--json", "--expect-efa", "32", "--require-efa"}, strings.NewReader(tc.input), &out, io.Discard)
		if tc.pass != (err == nil) || (!tc.pass && !errors.Is(err, errRequireEFA)) || out.Len() == 0 {
			t.Fatal(tc.input, err, out.String())
		}
		if tc.input == string(socketFixture(t, "mixed")) && strings.Count(out.String(), "\n") != 2 {
			t.Fatal("gate stopped before reporting all attempts")
		}
	}
}
