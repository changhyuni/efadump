// SPDX-License-Identifier: BSD-2-Clause
package nccl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestTaggedRanksAndFragments(t *testing.T) {
	var in strings.Builder
	for i := 0; i < 16; i++ {
		fmt.Fprintf(&in, "[1,%d]<stdout>:node-%d:%d:11 [%d] %s", i, i/8, 100+i, i%8, selection)
		fmt.Fprintf(&in, "[1,%d]<stderr>:node-%d:%d:12 [%d] %s", i, i/8, 100+i, i%8, network)
		if i < 12 {
			fmt.Fprintf(&in, "aux-%d:44:88 [-1] NCCL INFO CUDA driver version 12000\n", i)
		}
	}
	for _, data := range []string{in.String(), mpiTag.ReplaceAllString(in.String(), "")} {
		raw, _ := explain(t, []byte(data), "--summary", "--json", "--require-efa")
		var s summary
		if err := json.Unmarshal([]byte(raw), &s); err != nil || s.Attempts != 16 || s.Streams != 16 || s.EFA != 16 || s.Failed != 0 || strings.Contains(raw, "node-") {
			t.Fatal(raw, err)
		}
	}
	out, _ := explain(t, []byte(in.String()), "--json", "--show-stream-key")
	if !strings.Contains(out, "node-0:100[0]") || strings.Contains(out, "<stdout>") || strings.Contains(out, "aux-") {
		t.Fatal(out)
	}
	out, _ = explain(t, []byte(in.String()), "--json")
	if strings.Contains(out, "stream_key") || strings.Contains(out, "node-") {
		t.Fatal("identity leak")
	}
	for _, bad := range []string{netSocket, selection, commDone, viaSocket, "NCCL WARN NET/OFI Couldn't open CQ. RC: -1\n", "NCCL WARN NET/OFI Operation with NULL context completed with error\n"} {
		if err := Explain([]string{"--require-efa"}, strings.NewReader(in.String()+"lost:1:2 [0] "+bad), io.Discard, io.Discard); !errors.Is(err, errRequireEFA) {
			t.Fatal("ignored real evidence", bad, err)
		}
	}
	if err := Explain([]string{"--require-efa"}, strings.NewReader("aux:2:3 [-1] NCCL INFO unrelated\n"), io.Discard, io.Discard); !errors.Is(err, errRequireEFA) {
		t.Fatal(err)
	}
}

func TestMultipleTagsAndRailMismatch(t *testing.T) {
	data := "[1,0]<stdout>:" + strings.TrimSpace(selection) + "[1,1]<stdout>:" + netSocket + "[1,0]<stderr>:" + network
	rows, err := parseReports(strings.NewReader(data))
	if err != nil || len(rows) != 2 || rows[0].Finding != "efa_selected" || rows[1].Finding != "socket_selected" {
		t.Fatal(rows, err)
	}
	for _, kind := range []string{"data", "control"} {
		part := ""
		if kind == "control" {
			part = "control "
		}
		input := selection + network + "NCCL WARN NET/OFI Unexpected number of remote " + part + "rails for dev 0. Expected 3 but got 2\n"
		var b bytes.Buffer
		err := Explain([]string{"--require-efa", "--json"}, strings.NewReader(input), &b, io.Discard)
		var r report
		if !errors.Is(err, errRequireEFA) || json.Unmarshal(b.Bytes(), &r) != nil || r.Finding != "efa_rail_mismatch" || r.Rail == nil || r.Rail.Kind != kind || r.Rail.Expected != 3 || r.Rail.Observed != 2 {
			t.Fatal(b.String(), err)
		}
	}
	out, _ := explain(t, []byte(selection+network+"NCCL WARN [Service thread] Error encountered progressing operation=Connect, res=3\n"), "--summary")
	if !strings.Contains(out, "check[efa_connect_failed]") || !strings.Contains(out, "security-groups") {
		t.Fatal(out)
	}
}

func TestFailedMPIJobIsNotAHealthySelection(t *testing.T) {
	base := selection + network + commDone
	for _, line := range []string{
		"mpirun noticed that process rank 3 with PID 44 on node private-worker exited on signal 9 (Killed).",
		"mpirun detected that one or more processes exited with non-zero status, thus causing",
		"Primary job terminated normally, but 1 process returned\na non-zero exit code. Per user-direction, the job has been aborted.",
		"[1,7]<stderr>:MPI_ABORT was invoked on rank 7 in communicator MPI_COMM_WORLD",
	} {
		for _, args := range [][]string{{"--summary", "--json", "--require-efa"}, {"--require-efa"}, {"--require-efa", "--json"}} {
			var out bytes.Buffer
			err := Explain(args, strings.NewReader(base+line), &out, io.Discard)
			if !errors.Is(err, errRequireEFA) || !strings.Contains(out.String(), "mpi_job_aborted") || strings.Contains(out.String(), "private-worker") {
				t.Fatal(line, err, out.String())
			}
			if args[0] == "--summary" {
				var s summary
				if json.Unmarshal(out.Bytes(), &s) != nil || s.EFA != 1 || s.Attempts != 1 || s.Streams != 1 || s.JobFailure == "" {
					t.Fatal(out.String())
				}
			}
		}
	}
	if err := Explain([]string{"--require-efa"}, strings.NewReader(base+"NCCL INFO comm 123 Abort COMPLETE\nmpirun exited on signal test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestConsolidatedLogs(t *testing.T) {
	args := []string{"--require-efa", "--summary", "--expect-streams", "2"}
	var out bytes.Buffer
	err := Explain(args, strings.NewReader(selection+network), &out, io.Discard)
	if !errors.Is(err, errRequireEFA) || !strings.Contains(out.String(), "stream_count_mismatch") {
		t.Fatal(err, out.String())
	}
	explain(t, []byte("[1,0]<stdout>:"+selection+"[1,0]<stdout>:"+network+"[1,1]<stdout>:"+selection+"[1,1]<stdout>:"+network), args...)
	for _, msg := range []string{"NCCL_NET_PLUGIN set by environment to none.", "NET/Plugin: Plugin name set by env to none", "NCCL_NET_PLUGIN=none"} {
		s, _ := explain(t, []byte("NCCL INFO "+msg+"\n"+netMissing+netSocket), "--summary")
		if !strings.Contains(s, "NCCL_NET_PLUGIN=none") || strings.Contains(s, "LD_LIBRARY_PATH") || !strings.Contains(s, "socket_selected=1") {
			t.Fatal(s)
		}
	}
	s, _ := explain(t, []byte(selection), "--summary")
	if !strings.Contains(s, "without an INIT") || !strings.Contains(s, "NCCL_DEBUG_SUBSYS=INIT,NET") {
		t.Fatal(s)
	}
}

func TestEarlyPluginSetting(t *testing.T) {
	log := "worker:11:5 [-1] NCCL INFO NCCL_NET_PLUGIN set by environment to none.\n" +
		"worker:11:6 [0] NCCL INFO Using network Socket\n" +
		"worker:12:6 [0] NCCL INFO Using network Socket\n" +
		"other:11:6 [0] NCCL INFO Using network Socket\n"
	rows, err := parseReports(strings.NewReader(log))
	if err != nil || len(rows) != 3 || !rows[0].PluginDisabled || rows[1].PluginDisabled || rows[2].PluginDisabled {
		t.Fatal(err, rows)
	}
}
