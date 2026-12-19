// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const selection = "NCCL INFO NET/OFI Selected provider is efa, fabric is efa-direct (found 32 nics)\n"
const network = "NCCL INFO Using network Libfabric\n"

func TestNCCLFindings(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{selection + network, "efa_selected"},
		{"NCCL INFO NET/OFI Selected Provider is efa\n" + network, "efa_selected"},
		{"NCCL INFO Bootstrap : Using network Socket\nNCCL INFO NET/Socket : Using [0]eth0\n" + network, "insufficient_evidence"},
		{"NCCL INFO NET/OFI Setting provider_filter to efa\n" + network, "insufficient_evidence"},
		{selection, "insufficient_evidence"},
		{selection + "NCCL INFO Using network Socket\n", "socket_selected"},
		{"NCCL INFO Using network socket\n" + network, "conflicting_evidence"},
		{selection + "NCCL INFO NET/OFI Selected provider is tcp\n" + network, "conflicting_evidence"},
		{selection + "NCCL WARN NET/OFI Initializing plugin failed\n", "ofi_init_failed"},
		{selection + "NCCL WARN NET/OFI Caught exception in plugin init: invalid topo group size\n", "invalid_topology"},
		{"NCCL INFO Using network IB\n", "other_transport"},
		{"NCCL INFO NET/OFI Selected provider is confidential\n" + network, "other_transport"},
	} {
		out, log := cli(t, []byte(tc.input), "explain", "nccl", "--json")
		var row ncclReport
		if json.Unmarshal([]byte(out), &row) != nil || row.Finding != tc.want || row.Check == "" || strings.Contains(out+log, "confidential") {
			t.Errorf("%s: %s", tc.want, out)
		}
	}
}

func TestNCCLStreamsAndAttempts(t *testing.T) {
	const hostA = "private-a:56789:12345 [0] "
	const hostB = "private-b:56789:12345 [0] "
	const hostC = "private-a:56789:12345 [1] "
	input := "sensitive application log\n" + hostA + selection + hostB + network + hostC + network +
		"[2026-12-19 00:00:00] private-a:56789:888 [0] plugin.cpp:8 NCCL WARN NET/OFI Unexpected topo group size of 0\n" +
		hostA + "NCCL INFO NET/OFI Initializing aws-ofi-nccl 1.23.1\n" + hostA + network +
		hostA + "NCCL INFO comm 0xface rank 0 - Init COMPLETE\n" +
		hostA + "NCCL INFO comm 0xdead rank 0 - Init START\n" + hostA + selection + hostA + network +
		hostA + "NCCL INFO Channel 00 : 0 -> 1 via NET/Libfabric/0/GDRDMA\n" +
		hostA + "NCCL INFO NET/OFI gin GDAKI: createContext done (nranks=4 rank=0 secret)\n"
	out, log := cli(t, []byte(input), "explain", "nccl", "--json")
	parts := strings.Split(strings.TrimSpace(out), "\n")
	if len(parts) != 5 {
		t.Fatal(out)
	}
	var rows [5]ncclReport
	for i, p := range parts {
		if err := json.Unmarshal([]byte(p), &rows[i]); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []string{"invalid_topology", "insufficient_evidence", "insufficient_evidence", "insufficient_evidence", "efa_selected"} {
		if rows[i].Finding != want {
			t.Fatal(i, out)
		}
	}
	if rows[0].NICs == nil || *rows[0].NICs != 32 || rows[0].Fabric != "efa-direct" || rows[0].Initialization != "failed" ||
		rows[3].Stream != 1 || rows[3].Attempt != 2 || rows[3].Provider != "unknown" || rows[3].Initialization != "complete" ||
		!rows[4].GDRDMA || !rows[4].GDA || rows[4].Attempt != 3 {
		t.Fatal(out)
	}
	human, _ := cli(t, []byte(input), "explain", "nccl")
	for _, bad := range []string{"private", "56789", "sensitive", "0x", "secret", "plugin.cpp"} {
		if strings.Contains(out+log+human, bad) {
			t.Fatal(bad)
		}
	}
}

func TestNCCLSelectionBeforeCommunicator(t *testing.T) {
	start := "NCCL INFO comm 0xbeef rank 0 - Init START\n"
	complete := "NCCL INFO comm 0xbeef rank 0 - Init COMPLETE\n"
	rows, err := ncclReports(strings.NewReader(selection + network + start + complete + start + complete))
	if err != nil || len(rows) != 2 || rows[0].Finding != "efa_selected" ||
		rows[0].Initialization != "complete" || rows[1].Finding != "insufficient_evidence" {
		t.Fatal(rows, err)
	}
}

func TestNCCLCommunicatorMarkers(t *testing.T) {
	const detail = " comm 0xbeef rank 0 nranks 2 cudaDev 0 nvmlDev 0 busId 0 commId 0xfeed - Init "
	for _, api := range []string{"ncclCommInitRank", "ncclCommInitRankConfig", "ncclCommInitRankScalable", "ncclCommInitAll", "ncclCommSplit", "ncclCommShrink", "ncclCommGrow"} {
		init := "NCCL INFO [Rank 0] " + api + detail + "START\nNCCL INFO " + api + detail + "COMPLETE\n"
		for _, second := range []string{network, selection + network, "NCCL INFO Using network Socket\n"} {
			input := selection + network + init + second + init
			rows, err := ncclReports(strings.NewReader(input))
			if err != nil || len(rows) != 2 || rows[0].Finding != "efa_selected" || rows[0].Initialization != "complete" ||
				rows[1].Attempt != 2 || rows[1].Initialization != "complete" || rows[1].Stream != rows[0].Stream {
				t.Fatalf("%s: expected two completed attempts, got %v %v", api, rows, err)
			}
			if second == network && (rows[1].Network != "libfabric" || rows[1].Provider != "unknown" || rows[1].Finding != "insufficient_evidence") ||
				second == selection+network && rows[1].Finding != "efa_selected" ||
				strings.Contains(second, "Socket") && rows[1].Finding != "socket_selected" {
				t.Errorf("%s: incorrect second selection %+v", api, rows[1])
			}
		}
	}
	out, _ := cli(t, []byte(selection+network+"NCCL INFO unrelated comm 0xbeef - Init COMPLETE\n"), "explain", "nccl")
	if !strings.Contains(out, "init=unknown") || strings.Contains(out, "beef") {
		t.Fatal(out)
	}
}

func TestNCCLRejectsInvalidInput(t *testing.T) {
	for _, in := range []string{"", "unrelated confidential data", network + strings.Repeat("x", 1<<20+1), strings.Repeat("NCCL INFO NET/OFI Initializing aws-ofi-nccl\n", 1025)} {
		var out, log bytes.Buffer
		err := run(context.Background(), []string{"explain", "nccl"}, strings.NewReader(in), &out, &log)
		if err == nil || out.Len() > 0 || strings.Contains(err.Error()+log.String(), "confidential") {
			t.Fatal(err, out.Len())
		}
	}
}
