// SPDX-License-Identifier: BSD-2-Clause
package nccl

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/changhyuni/efadump/internal/testutil"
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
		out, log := explain(t, []byte(tc.input), "--json")
		var row report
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
	out, log := explain(t, []byte(input), "--json")
	parts := strings.Split(strings.TrimSpace(out), "\n")
	if len(parts) != 5 {
		t.Fatal(out)
	}
	var rows [5]report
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
	human, _ := explain(t, []byte(input))
	for _, bad := range []string{"private", "56789", "sensitive", "0x", "secret", "plugin.cpp"} {
		if strings.Contains(out+log+human, bad) {
			t.Fatal(bad)
		}
	}
}

func TestNCCLSelectionBeforeCommunicator(t *testing.T) {
	start := "NCCL INFO comm 0xbeef rank 0 - Init START\n"
	complete := "NCCL INFO comm 0xbeef rank 0 - Init COMPLETE\n"
	rows, err := parseReports(strings.NewReader(selection + network + start + complete + start + complete))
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
			rows, err := parseReports(strings.NewReader(input))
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
	out, _ := explain(t, []byte(selection+network+"NCCL INFO unrelated comm 0xbeef - Init COMPLETE\n"))
	if !strings.Contains(out, "init=unknown") || strings.Contains(out, "beef") {
		t.Fatal(out)
	}
}

func TestNCCLRejectsInvalidInput(t *testing.T) {
	for _, in := range []string{"", "unrelated confidential data", network + strings.Repeat("x", 1<<20+1), strings.Repeat("NCCL INFO NET/OFI Initializing aws-ofi-nccl\n", 1025)} {
		var out, log bytes.Buffer
		err := Explain(nil, strings.NewReader(in), &out, &log)
		if err == nil || out.Len() > 0 || strings.Contains(err.Error()+log.String(), "confidential") {
			t.Fatal(err, out.Len())
		}
	}
}

func TestNCCLConnectAfterInit(t *testing.T) {
	data := testutil.Example(t, "efa-connect", "nccl.txt")
	rows, err := parseReports(bytes.NewReader(data))
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	for i, r := range rows {
		if r.Stream != i+1 || r.Attempt != 1 || r.Initialization != "complete" || r.Finding != "efa_connect_failed" ||
			!r.ConnectError || !r.CompletionError || !r.AfterInit || r.GroupWarning || r.Provider != "efa" ||
			r.Network != "libfabric" || r.NICs == nil || *r.NICs != 16 {
			t.Fatalf("%+v", r)
		}
	}
	human, _ := explain(t, data)
	output, _ := explain(t, data, "--json")
	for _, word := range []string{"worker-a", "711", "proxy.cc", "0x1"} {
		if strings.Contains(output+human, word) {
			t.Errorf("output contains %s", word)
		}
	}
	if strings.Count(human, "error_after_init=true") != 2 || !strings.Contains(output, `"connect_error":true`) {
		t.Fatal(output, human)
	}
}

func TestNCCLRuntimeEvidence(t *testing.T) {
	const complete = "NCCL INFO comm 0x4242 rank 1 - Init COMPLETE\n"
	const connect = "NCCL WARN [Service thread] Error encountered progressing operation=Connect, res=3\n"
	const proxy = "NCCL WARN [Proxy Service 3] Failed to execute operation Connect from rank 3, retcode 3\n"
	const ofi = "NCCL WARN NET/OFI Operation with NULL context completed with error\n"
	const banner = "\n************\n* This error indicates that the security group on either this instance or the peer instance\n"
	const request = "NCCL WARN NET/OFI Request 0xabcdef (send) completed with error: err: 113, flags: 0, prov_errno: 15, strerror: private-secret\n"
	const sel = selection + network
	for _, tc := range []struct {
		title, input, want string
		late               bool
	}{
		{"completion only", sel + complete + ofi, "efa_completion_error", true},
		{"connect only", sel + complete + proxy, "efa_connect_failed", true},
		{"before complete", sel + connect + complete, "efa_connect_failed", false},
		{"incomplete log with OFI", selection + ofi + proxy, "efa_connect_failed", false},
		{"unattributed connect", selection + connect, "insufficient_evidence", false},
		{"unrelated bootstrap", sel + complete + "NCCL WARN Bootstrap connection refused\n", "efa_selected", false},
		{"unrelated operation", sel + strings.Replace(connect, "=Connect,", "=ConnectOther,", 1), "efa_selected", false},
		{"unscoped test failure", sel + complete + "worker: Test NCCL failure all_reduce.cu:44\n", "efa_selected", false},
		{"info only", sel + strings.Replace(connect, "WARN", "INFO", 1), "efa_selected", false},
		{"socket", selection + "NCCL INFO Using network Socket\n" + connect, "socket_selected", false},
		{"other provider", "NCCL INFO NET/OFI Selected provider is tcp\n" + network + connect + ofi, "other_transport", false},
		{"topology wins", sel + "NCCL WARN NET/OFI Unexpected topo group size of 0\n" + connect, "invalid_topology", false},
		{"conflict wins", sel + "NCCL INFO Using network Socket\n" + connect, "conflicting_evidence", false},
		{"explicit banner", sel + complete + request + banner + connect, "efa_security_group_warning", true},
		{"no cause from error code", sel + request, "efa_completion_error", false},
		{"unrelated banner", sel + complete + ofi + banner, "efa_completion_error", true},
		{"intervening text", sel + request + "unrelated\n" + banner, "efa_completion_error", false},
		{"interleaved banner", sel + request + "other:1:2 [0] " + network + banner, "efa_completion_error", false},
	} {
		t.Run(tc.title, func(t *testing.T) {
			rows, err := parseReports(strings.NewReader(tc.input))
			if err != nil || len(rows) == 0 {
				t.Fatal(err)
			}
			r := rows[0]
			if r.Finding != tc.want || r.AfterInit != tc.late || r.GroupWarning != (tc.want == "efa_security_group_warning") {
				t.Fatalf("%+v", r)
			}
			out, log := explain(t, []byte(tc.input), "--json")
			if strings.Contains(out+log, "private-secret") || strings.Contains(out+log, "abcdef") {
				t.Fatal("raw OFI warning leaked")
			}
		})
	}
}

func TestNCCLRuntimeIsolation(t *testing.T) {
	const a = "a:10:11 [0] "
	const b = "b:10:11 [0] "
	const c = "a:10:11 [1] "
	const done = "NCCL INFO comm 0x1 rank 0 - Init COMPLETE\n"
	const failure = "NCCL WARN [Service thread] Error encountered progressing operation=Connect, res=3\n"
	log := a + selection + b + selection + c + selection + a + network + b + network + c + network + a + done + b + done + c + done +
		"a:10:12 [0] " + failure + a + selection + a + network + a + done
	rows, err := parseReports(strings.NewReader(log))
	if err != nil || len(rows) != 4 || !rows[0].AfterInit || rows[0].Finding != "efa_connect_failed" || rows[3].Attempt != 2 {
		t.Fatal(rows, err)
	}
	for _, r := range rows[1:] {
		if r.Finding != "efa_selected" || r.AfterInit || r.ConnectError || r.CompletionError || r.GroupWarning {
			t.Fatalf("%+v", r)
		}
	}
}

func explain(t *testing.T, in []byte, args ...string) (string, string) {
	t.Helper()
	var out, log bytes.Buffer
	if err := Explain(args, bytes.NewReader(in), &out, &log); err != nil {
		t.Fatalf("%s: %v\n%s", args, err, log.String())
	}
	return out.String(), log.String()
}
