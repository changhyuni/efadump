// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/changhyuni/efadump/internal/testutil"
	"github.com/changhyuni/efadump/internal/trace"
)

func TestTCPDumpOptions(t *testing.T) {
	for _, tc := range []struct{ short, long string }{
		{"-nnD", "--list-interfaces"},
		{"-i any -L", "--list-data-link-types --interface=3"},
		{"-nnlpi5 -Us0 -y252 -c2", "--interface=demo --snapshot-length=65535 --packet-buffered --immediate-mode --no-promiscuous-mode --linktype=wireshark_upper_pdu -c2"},
		{"-nnvvi5 -Qout -# -tttt", "--interface=demo --direction=out --number -v -v -tttt"},
		{"-i5 -nnvvs0 -Uw-", "demo -w -"},
		{"-i5 -Qout -s262144 -c1 -- write", "demo -c 1 outbound and write"},
	} {
		short, _ := testutil.Run(t, run, nil, strings.Fields(tc.short)...)
		long, _ := testutil.Run(t, run, nil, strings.Fields(tc.long)...)
		if short == "" || short != long {
			t.Errorf("different output for %q and %q", tc.short, tc.long)
		}
	}
}

func TestDataDirection(t *testing.T) {
	for _, tc := range []struct{ args, count string }{
		{"-Qin", "2"}, {"-Q out", "2"}, {"--direction=inout", "9"},
		{"--direction=in read", "1"}, {"-Qout read or write", "1"},
		{"-Qin outbound", "0"}, {"inbound or outbound", "4"},
		{"not (inbound or outbound)", "5"}, {"-Qinout cq", "4"},
	} {
		args := append([]string{"-r", "../../examples/sockets-loopback.pcapng", "--count"}, strings.Fields(tc.args)...)
		got, _ := testutil.Run(t, run, nil, args...)
		if got != tc.count+"\n" {
			t.Error(tc.args, got)
		}
	}
	for _, tc := range []struct{ expr, ops string }{
		{"inbound", "READ RECV TRECV"},
		{"outbound and (retry or bytes > 1)", "WRITE SEND TSEND"},
		{"not outbound and not (mr or cq or cq_err)", "READ RECV TRECV"},
	} {
		f, err := projectFilter(tc.expr, probeOnly)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, op := range trace.Operations() {
			if f(trace.Event{Op: op}) {
				got = append(got, op)
			}
		}
		if strings.Join(got, " ") != tc.ops {
			t.Error(tc.expr, got)
		}
	}
	out, log := testutil.Run(t, run, nil, "demo", "-Qout", "--errors", "--mr-summary")
	if !strings.Contains(out, "retry") || !strings.Contains(log, "mr_paired=1 ") {
		t.Fatal(out, log)
	}
}

func TestSkipAndPrintSampling(t *testing.T) {
	// Skip and count apply to matches. Sampling only affects what is printed.
	path := filepath.Join(t.TempDir(), "events.pcapng")
	out, log := testutil.Run(t, run, nil, "demo", "-w", path, "--skip=1", "-c2", "--print-sampling", "2", "-#tq", "outbound")
	if strings.TrimSpace(out) != "2  DEMO 4242 WRITE 1048576B accepted" ||
		!strings.Contains(log, "shown=2") || !strings.Contains(log, "skipped=1 printed=1") {
		t.Fatal(out, log)
	}
	got, _ := testutil.Run(t, run, nil, "-r", path, "--count", "accepted")
	if got != "2\n" {
		t.Fatal(got)
	}
	list := []byte(path + "\n" + path + "\n")
	got, _ = testutil.Run(t, run, list, "-V-", "--skip", "2", "-c1", "-#tq")
	if strings.TrimSpace(got) != "3  DEMO 4242 WRITE 1048576B accepted" {
		t.Fatal(got)
	}
	got, _ = testutil.Run(t, run, list, "-V-", "--skip", "2", "-c1", "--count")
	if got != "3\n" {
		t.Fatal(got)
	}
	got, _ = testutil.Run(t, run, nil, "demo", "--skip=0", "--print-sampling=3", "--json")
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, "retry") || !strings.Contains(got, "MR_DEREG") {
		t.Fatal(got)
	}
	got, _ = testutil.Run(t, run, nil, "demo", "--skip=7", "-w-")
	n, _ := testutil.Run(t, run, []byte(got), "-r-", "--count")
	if n != "0\n" {
		t.Fatal(n)
	}
}

func TestNormalizedUpperPDUDump(t *testing.T) {
	input := demoBytes(t)
	pdu := firstPDU(t)
	n := len(pdu)
	want := strings.TrimSpace(hex.Dump(pdu))
	for _, args := range [][]string{{"demo"}, {"-r-"}} {
		out, _ := testutil.Run(t, run, input, append(args, "-eXX", "--lengths", "-c1")...)
		if !strings.Contains(out, fmt.Sprintf("caplen %d len %d WIRESHARK_UPPER_PDU (252)", n, n)) || !strings.Contains(out, want) {
			t.Fatal(out)
		}
	}
	// A manipulated TLV must never reach either hex display mode.
	if !bytes.Contains(pdu, []byte("[DEMO]")) {
		t.Fatal("missing test TLV")
	}
	altered := ngSection(binary.LittleEndian, bytes.Replace(pdu, []byte("[DEMO]"), []byte("SECRET"), 1))
	for _, mode := range []string{"-xx", "-XX"} {
		good, _ := testutil.Run(t, run, input, "-r-", mode, "-c1")
		got, _ := testutil.Run(t, run, altered, "-r-", mode, "-c1")
		if got != good || !strings.Contains(got, "00 0c 00 04 6a 73 6f 6e") || strings.Contains(got, "SECRET") {
			t.Fatal(got)
		}
	}
}

func TestTCPDumpConflicts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Never attempt a live attachment if argument validation regresses.
	path := filepath.Join(t.TempDir(), "must-not-exist")
	for _, line := range []string{
		"demo -Qtx", "demo --direction=", "demo -s128", "demo --snapshot-length=-1",
		"demo -y EN10MB", "demo -xxx", "demo -XXx", "demo --skip=-1", "demo --print-sampling 0",
		"demo --buffer-size 64", "-i both --pid 1 --buffer-size=3", "-i driver --pid 1 -Qin",
		"-i ofi --pid 1 -Qout --ofi-ops read,recv", "-i both --pid 1 -Qin --ofi-ops mr",
		"-D", "-i any -L",
	} {
		args := append(strings.Fields(line), "-w", path)
		if err := run(ctx, args, nil, io.Discard, io.Discard); err == nil || err == context.Canceled {
			t.Errorf("accepted %q", line)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s opened a file before validation", line)
		}
	}
	for _, line := range []string{
		"demo --print-sampling=2 --count", "demo --print-sampling=1 -w-", "demo --json -e",
		"demo --count --lengths", "-i bad -L", "-DL", "demo host 192.0.2.1", "demo tcp port 443",
	} {
		if err := run(ctx, strings.Fields(line), nil, io.Discard, io.Discard); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
