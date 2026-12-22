// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/changhyuni/efadump/internal/trace"
)

func TestDriverMemoryPaths(t *testing.T) {
	s := mrStats{}
	start := time.Unix(0, 0)
	size := uint64(8192)
	ev := trace.Event{At: start, PID: 3, Op: "MR_DMABUF", MR: "m1", Source: "driver", Status: "ok", Bytes: &size}
	s.observe(ev)
	ev.Op, ev.At = "MR_DEREG", start.Add(33_677_513_775)
	s.observe(ev)
	ev.Op, ev.MR, ev.Bytes = "MR_REG", "m2", nil
	s.observe(ev)
	ev.Status = "error"
	s.observe(ev)
	var b bytes.Buffer
	s.report(&b)
	for _, want := range []string{"mr_registered=2", "mr_paired=1", "mr_max_ns=33677513775 mr_max=33.7s", "mr_reg=1 mr_reg_bytes=unknown", "mr_dmabuf=1 mr_dmabuf_bytes=8192"} {
		if !strings.Contains(b.String(), want) {
			t.Fatal(b.String())
		}
	}
}
func TestOperatorHintsAndTargetOptions(t *testing.T) {
	if _, err := compileFilter("op = reg"); err == nil || !strings.Contains(err.Error(), "mr_reg, mr_dmabuf") {
		t.Fatal(err)
	}
	for _, s := range []string{"demo --wait", "--pid 7 --pid 7", "--comm abc --pid 7", "hook --pid 7 --pid 8", "--comm abc --expect-pids 2", "--comm abc --cgroup /", "--comm abc --wait-timeout 1s", "--comm abc --wait --wait-timeout 0", "--comm 1234567890123456", "--pid 1 --pid 3 -B 262144"} {
		if err := Run(context.Background(), strings.Fields(s), strings.NewReader(""), io.Discard, io.Discard, ""); err == nil {
			t.Fatal(s)
		}
	}
}

func TestProjectedFilters(t *testing.T) {
	for _, tc := range []struct {
		expr string
		ops  string
	}{
		{"mr", "MR"}, {"bytes > 0 and (read or write)", "WRITE READ"},
		{"not (send or recv or tsend or trecv)", "MR WRITE READ"},
		{"not (send and error)", "MR WRITE READ SEND RECV TSEND TRECV"},
		{"not (not (read or write) or bytes > 1)", "WRITE READ"},
		{"source=driver", ""}, {"driver or op=tsend", "TSEND"},
		{"(pid=1 and write) or (pid=2 and read)", "WRITE READ"},
		{"mr = m1 or retry", "MR WRITE READ SEND RECV TSEND TRECV"},
	} {
		f, err := projectFilter(tc.expr, probeOnly)
		if err != nil {
			t.Fatal(tc.expr, err)
		}
		var names []string
		for _, op := range []string{"MR", "WRITE", "READ", "SEND", "RECV", "TSEND", "TRECV"} {
			if f(trace.Event{Op: op, Source: "ofi"}) {
				names = append(names, op)
			}
		}
		if strings.Join(names, " ") != tc.ops {
			t.Fatal(tc.expr, names)
		}
	}
	for _, args := range []string{"-i ofi --pid 77 --ofi-ops mr write", "-i driver --pid 1 --ofi-ops mr", "-i both --pid 1 --ofi-ops wrong", "-i demo --pod-uid x", "-i driver --comm abc --cgroup-prefix /", "-i driver --comm abc --pod-uid pod"} {
		if err := Run(context.Background(), strings.Fields(args), strings.NewReader(""), io.Discard, io.Discard, ""); err == nil || strings.Contains(err.Error(), "process 77") {
			t.Fatal(args, err)
		}
	}
}

func TestSummaryPIDProjection(t *testing.T) {
	for _, expr := range []string{"pid = 4242 and write", "not (pid != 4242 or error)", "(pid 4242 or pid 4321) and mr_reg"} {
		var log bytes.Buffer
		if err := Run(context.Background(), []string{"demo", "--mr-summary", expr}, strings.NewReader(""), io.Discard, &log, ""); err != nil || !strings.Contains(log.String(), "mr_paired=1 ") {
			t.Fatal(err, log.String())
		}
		log.Reset()
		if err := Run(context.Background(), []string{"demo", "--mr-summary", strings.ReplaceAll(expr, "4242", "12")}, strings.NewReader(""), io.Discard, &log, ""); err != nil || !strings.Contains(log.String(), "mr_registered=0 ") {
			t.Fatal(err, log.String())
		}
	}
	s := mrStats{}
	rc := int32(-22)
	s.observe(trace.Event{Source: "driver", Op: "MR_DEREG", Status: "error", RC: &rc})
	var log bytes.Buffer
	s.report(&log)
	if !strings.Contains(log.String(), "mr_dereg_einval=1") || !strings.Contains(log.String(), "teardown") || s.closed != 0 {
		t.Fatal(log.String())
	}
}

func TestMRCorrelatedCounters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.jsonl")
	var raw bytes.Buffer
	w := captureWriter{dst: &raw}
	if err := w.header(); err != nil {
		t.Fatal(err)
	}
	size := uint64(8192)
	for _, rec := range []struct {
		pid uint32
		sec int64
		op  string
	}{
		{7, 1, "MR_REG"}, {8, 2, "MR_DMABUF"}, {8, 3, "MR_DEREG"}, {7, 5, "MR_DEREG"},
	} {
		e := trace.Event{At: time.Unix(rec.sec, 0), Source: "driver", Provider: "efa", PID: rec.pid, MR: "m9", Bytes: &size, Op: rec.op, Status: "ok"}
		if err := w.event(e); err != nil {
			t.Fatal(err)
		}
	}
	var log bytes.Buffer
	if err := Run(context.Background(), []string{"-r", "-", "--mr-summary", "--count", "pid = 8 and op = mr_dmabuf"}, bytes.NewReader(raw.Bytes()), io.Discard, &log, ""); err != nil || !strings.Contains(log.String(), "mr_registered=1 mr_paired=1") || !strings.Contains(log.String(), "mr_max=1s") {
		t.Fatal(err, log.String())
	}

	const active = `{"time":"1970-01-01T00:00:04Z","scope":"port","port":1,"device":"efa0","window_ns":1000000000,"delta":{"tx_bytes":23,"rx_bytes":0}}`
	for _, tc := range []struct {
		pid, rows, finding string
		used               int
	}{
		{"7", active, "port_activity_observed", 1},
		{"8", active, "no_usable_samples", 0},
		{"7", strings.Replace(active, ":23", ":0", 1), "no_port_delta", 1},
		{"7", strings.Replace(active, `"delta":`, `"may_be_cached":true,"delta":`, 1), "no_usable_samples", 0},
		{"7", strings.Replace(active, `"delta":`, `"reset":["tx_bytes"],"delta":`, 1), "no_usable_samples", 0},
		{"7", strings.Replace(active, `,"rx_bytes":0`, "", 1), "no_usable_samples", 0},
		{"7", strings.Replace(active, ":04Z", ":01Z", 1), "no_usable_samples", 0},
		{"7", strings.Replace(active, `"port"`, `"device"`, 1), "", 0},
		{"7", strings.Replace(active, `"delta":`, `"devices":16,"delta":`, 1), "", 0},
		{"9", active, "no_driver_mrs", 0},
	} {
		if err := os.WriteFile(path, []byte(tc.rows), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err := ExplainMR([]string{"-r", "-", "--pid", tc.pid, "--counters", path, "--json"}, bytes.NewReader(raw.Bytes()), &out, io.Discard)
		if tc.finding == "" {
			if err == nil {
				t.Fatal("invalid row accepted", tc.rows)
			}
			continue
		}
		var got mrEvidence
		if err != nil || json.Unmarshal(out.Bytes(), &got) != nil || got.Finding != tc.finding || got.Used != tc.used || got.JobTraffic != "unconfirmed" || strings.Contains(out.String(), "efa0") {
			t.Fatal(err, tc, out.String())
		}
	}
	var out bytes.Buffer
	if err := ExplainMR([]string{"-r", "-"}, bytes.NewReader(demoBytes(t)), &out, io.Discard); err != nil || !strings.Contains(out.String(), "synthetic") {
		t.Fatal(err, out.String())
	}
}
