// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/changhyuni/efadump/internal/testutil"
	"github.com/changhyuni/efadump/internal/trace"
)

func run(ctx context.Context, args []string, in io.Reader, dst, log io.Writer) error {
	return Run(ctx, args, in, dst, log, "test usage")
}

func TestEventPredicates(t *testing.T) {
	for expr, want := range map[string]int{
		"write": 2, "mr": 3, "op MR": 1, "mr m18e70": 2, "tag=m18e70": 2,
		"driver and remote RW": 2, "provider efa and source=ofi": 4,
		"pid 4242 tid==4245 not driver": 4, "WRITE && (retry || rc=0)": 2,
		"retry or accepted and send": 2, "(retry or accepted) and send": 1,
		"call >= 3us and call_ns < 10us": 1, "write bytes>=1MiB rc=-11": 1,
		"greater 1M": 5, "less 128": 1, "len=8MiB": 3, "size>1000KB": 5,
		"synthetic && !dmabuf": 3, "hmem != system": 1, "status!=accepted": 4,
		"cq or cq_err or incomplete": 0, "not (read or write)": 4,
	} {
		out, _ := testutil.Run(t, run, nil, "-i5", "--count", expr)
		if out != strconv.Itoa(want)+"\n" {
			t.Errorf("%s got %q", expr, out)
		}
	}
	for _, expr := range []string{"pid", "rc >= 2147483648", "len 5mbps", "tag nope", "status broken", "pid -1", "len=18446744073709551615GiB", "remote > RW", "host 127.0.0.1", "provider fake", "!", "()", "write (send", "send or", "send && && retry", "send )", "op == foo", "call -1ns", strings.Repeat("send ", 257)} {
		if _, err := compileFilter(expr); err == nil {
			t.Errorf("accepted %q", expr)
		}
	}
	for _, field := range []string{"tid", "rc", "bytes", "call"} {
		f, err := compileFilter(field + " != 123")
		if err != nil || f(trace.Event{}) {
			t.Errorf("missing %s", field)
		}
	}
}

func TestCLISelection(t *testing.T) {
	data := demoBytes(t)
	out, log := testutil.Run(t, run, data, "-r", "-", "-nnlc1", "--count", "write", "and", "retry")
	if out != "1\n" || !strings.Contains(log, "events=3 shown=1 retry=1") {
		t.Fatal(out, log)
	}
	out, log = testutil.Run(t, run, data, "-r-", "-ttttt", "--nano", "-#", "-q", "--mr-summary", "write")
	if !strings.Contains(out, "1  DEMO 00:00:00.000000000") || !strings.Contains(out, "2  DEMO 00:00:00.000021000") || !strings.Contains(log, "mr_paired=1 mr_unpaired=0") || !strings.Contains(log, "mr_max_ns=3698000") {
		t.Fatal(out, log)
	}
	out, _ = testutil.Run(t, run, []byte("write # comment\n and retry\n"), "demo", "-F-", "-tt", "-vvv")
	if !strings.Contains(out, "1767268800.000304") || !strings.Contains(out, "schema=efadump/1") {
		t.Fatal(out)
	}
	out, _ = testutil.Run(t, run, nil, "demo", "-t", "-q", "--min-bytes", "999999999")
	if out != "DEMO 4242 WRITE 1048576B retry\n" {
		t.Fatal(out)
	}
	for flag, expected := range map[string]string{"-ttt": "00:00:00.000183", "-tttt": "2026-01-01 12:00:00.000304Z", "-x": "00000000  7b 22", "-A": "\"time\":", "-X": "7b 22 74 69", "-D": "1. driver", "-L": "252 WIRESHARK_UPPER_PDU"} {
		args := []string{"demo", flag}
		if flag == "-D" || flag == "-L" {
			args = args[1:]
		}
		out, _ := testutil.Run(t, run, nil, args...)
		if !strings.Contains(out, expected) {
			t.Errorf("%s output lacks %s", flag, expected)
		}
	}
	out, _ = testutil.Run(t, run, nil, "-i", "demo", "--json", "--errors")
	if !json.Valid([]byte(out)) {
		t.Fatal(out)
	}
}

func TestCLIConflicts(t *testing.T) {
	for _, line := range []string{"trace", "--pid 1 -B 3", "-i any --pid 1 -B 524288", "-i demo -B 16", "-i hook -r -", "-i driver --layer both", "-r - -V list", "-r - -F -", "-i invalid", "demo -c0", "demo -c -1", "demo --pid 1", "demo -C0", "demo -tttttt", "demo -qv", "demo -A -X", "demo -vvvv", "demo --count --json", "demo --print", "demo -w - --print", "demo -w - -C 1", "demo -w name -W 1", "demo -w name -C 1 -G 2", "demo -w name -G 0", "demo -w name -G 1 -W 0", "demo -w name -C 1 -W 129", "demo -w bad%z -G 1", "demo --nano --micro", "convert", "read"} {
		if err := run(context.Background(), strings.Fields(line), strings.NewReader(""), io.Discard, io.Discard); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestSaveAndReplay(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file with spaces.pcapng")
	filter := filepath.Join(dir, "select")
	if err := os.WriteFile(filter, []byte("write or send\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, log := testutil.Run(t, run, nil, "demo", "-Uw", path, "--print", "-F", filter, "--json")
	if strings.Count(out, "\n") != 3 || !strings.Contains(log, "shown=3") {
		t.Fatal(out, log)
	}
	raw, _ := testutil.Run(t, run, nil, "read", "--json", path)
	if raw != out {
		t.Fatal("JSON did not round-trip")
	}
	list := []byte("# files\n" + path + "\n\n" + path + "\n")
	out, _ = testutil.Run(t, run, list, "-V", "-", "--count", "write")
	if out != "4\n" {
		t.Fatal(out)
	}
	subset, _ := testutil.Run(t, run, nil, "-r", path, "-w", "-", "retry")
	count, _ := testutil.Run(t, run, []byte(subset), "-r", "-", "--count")
	if count != "1\n" {
		t.Fatal(count)
	}
}

func TestSizeRing(t *testing.T) {
	base := filepath.Join(t.TempDir(), "capture")
	testutil.Run(t, run, nil, "demo", "-C1B", "-W2", "-w", base)
	for i, op := range []string{"SEND", "MR_DEREG"} {
		out, _ := testutil.Run(t, run, nil, "-r", base+strconv.Itoa(i), "-tq")
		if !strings.Contains(out, op) || strings.Count(out, "\n") != 1 {
			t.Fatal(out)
		}
	}
	if err := run(context.Background(), []string{"demo", "-C1B", "-W2", "-w", base}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("reused prior file")
	}
	testutil.Run(t, run, nil, "demo", "-C1B", "-w", base+".unbounded")
	out, _ := testutil.Run(t, run, nil, "-r", base+".unbounded5", "--count", "mr_dereg")
	if out != "1\n" {
		t.Fatal(out)
	}
}

func TestReplacedRingPath(t *testing.T) {
	base := filepath.Join(t.TempDir(), "ring")
	r := &rotation{base: base, size: 1, limit: 1}
	defer r.close()
	if err := r.next(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(base+"0", base+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+"0", []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.next(time.Now()); err == nil {
		t.Fatal("accepted replacement")
	}
	b, err := os.ReadFile(base + "0")
	if err != nil || string(b) != "retain" {
		t.Fatal("truncated unrelated file")
	}
}

func TestEventClockRotation(t *testing.T) {
	dir := t.TempDir()
	var stream bytes.Buffer
	for _, delta := range []int64{0, 1, 2, 10} {
		e := trace.Event{At: time.Unix(1767268800+delta, 0), PID: 1, Source: "ofi", Provider: "efa", Op: "WRITE", Status: "accepted"}
		if err := json.NewEncoder(&stream).Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	_, log := testutil.Run(t, run, stream.Bytes(), "convert", "-w", filepath.Join(dir, "%Y%m%d-%H%M%S.pcapng"), "-G2", "-W2")
	for name, count := range map[string]string{"20260101-120000.pcapng": "2\n", "20260101-120002.pcapng": "1\n"} {
		got, _ := testutil.Run(t, run, nil, "-r", filepath.Join(dir, name), "--count")
		if got != count {
			t.Fatal(name, got)
		}
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 2 || !strings.Contains(log, "shown=3") {
		t.Fatal(files, log)
	}
}

func TestMRBoundaries(t *testing.T) {
	o := &output{regions: &mrStats{}}
	s := o.regions
	e := trace.Event{At: time.Unix(0, 0), PID: 1, Source: "driver", MR: "ma", Op: "MR_REG", Status: "ok"}
	s.observe(e)
	o.endSection()
	e.Op = "MR_DEREG"
	s.observe(e)
	e.Op = "MR_REG"
	s.observe(e)
	s.observe(e)
	e.Op = "MR_DEREG"
	s.observe(e)
	e.Op = "MR_REG"
	e.MR = ""
	s.observe(e)
	e.MR = "mb"
	s.observe(e)
	e.PID = 2
	e.Op = "MR_DEREG"
	s.observe(e)
	if s.unmatched != 2 || s.closed != 0 || s.ambiguous == 0 || s.unpaired != 1 || s.untagged != 1 || len(s.active) != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestCompletionFiltersAndHints(t *testing.T) {
	const input = "libfabric:7:1750000000::efa:cq:trace_cq_readerr():1<trace> err 5 (private) prov_errno 10 (private)\n" +
		"libfabric:7:1750000001::efa:cq:trace_cq_readerr():1<trace> err 6 (private) prov_errno 13 (private)\n" +
		"libfabric:7:1750000002::efa:cq:trace_cq_readerr():1<trace> err 6 (private) prov_errno 15 (private)\n" +
		"libfabric:7:1750000003::efa:cq:trace_cq_readerr():1<trace> err -5 (private) prov_errno 999 (private)\n" +
		"libfabric:7:1750000004::efa:cq:trace_cq_readerr():1<trace> missing codes\n" +
		"libfabric:7:1750000005::efa:cq:trace_cq_read():1<trace> len 64\n"
	capture, _ := testutil.Run(t, run, []byte(input), "hook", "-w", "-")
	for expr, n := range map[string]int{"cq_err": 5, "cq_err and prov_errno=10": 1, "cq_err 5": 1, "cq_err=-5": 1, "cq_err != 5": 3, "prov_errno>=13": 3, "cq_err 6 prov_errno<15": 1, "cq_err or cq": 6, "cq_err != 0": 4, "prov_errno 0": 0, "cq_err prov_errno 999": 1} {
		out, _ := testutil.Run(t, run, []byte(capture), "-r", "-", "--count", expr)
		if out != strconv.Itoa(n)+"\n" {
			t.Error(expr, out)
		}
	}
	for _, invalid := range []string{"cq_err =", "cq_err=NaN", "prov_errno=2147483648", "prov_errno 0xA"} {
		if _, err := compileFilter(invalid); err == nil {
			t.Fatal(invalid)
		}
	}
	out, _ := testutil.Run(t, run, []byte(capture), "-r", "-", "-v")
	for _, word := range []string{"receiver not ready", "peer stopped responding", "peer never responded", "check posted receives", "prov_errno=999"} {
		if !strings.Contains(out, word) {
			t.Error(word, out)
		}
	}
	other, _ := testutil.Run(t, run, []byte(strings.ReplaceAll(input, "::efa:", "::sockets:")), "hook", "--provider", "sockets", "-v")
	if strings.Contains(capture+out+other, "private") || strings.Contains(other, "receiver not ready") || strings.Contains(other, "peer ") {
		t.Fatal("unexpected error text")
	}
}
