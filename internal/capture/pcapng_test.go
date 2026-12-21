// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/changhyuni/efadump/internal/trace"
)

func demoBytes(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := run(context.Background(), []string{"demo", "-w", "-"}, strings.NewReader(""), &b, io.Discard); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestPCAPNG(t *testing.T) {
	b := demoBytes(t)
	fixture, err := os.ReadFile("../../examples/efadump-demo.pcapng")
	if err != nil || !bytes.Equal(fixture, b) {
		t.Fatal("stale demo fixture; run make example", err)
	}
	le, be := binary.LittleEndian, binary.BigEndian
	blocks := 0
	for len(b) > 0 {
		if len(b) < 12 {
			t.Fatal("short block")
		}
		kind, n := le.Uint32(b), int(le.Uint32(b[4:]))
		if n%4 != 0 || n > len(b) || n < 12 || int(le.Uint32(b[n-4:n])) != n {
			t.Fatal("block size", n)
		}
		body := b[8 : n-4]
		switch blocks {
		case 0:
			if kind != 0x0a0d0d0a || le.Uint32(body) != 0x1a2b3c4d {
				t.Fatal("section header")
			}
		case 1:
			if kind != 1 || le.Uint16(body) != 252 || !bytes.Contains(body, []byte{9, 0, 1, 0, 9, 0, 0, 0}) {
				t.Fatal("interface or resolution")
			}
		default:
			if kind != 6 || le.Uint32(body) != 0 || le.Uint32(body[12:]) != le.Uint32(body[16:]) {
				t.Fatal("packet header")
			}
			ns := uint64(le.Uint32(body[4:]))<<32 | uint64(le.Uint32(body[8:]))
			p := body[20 : 20+le.Uint32(body[12:])]
			for _, code := range []uint16{12, 33, 36, 0} {
				size := int(be.Uint16(p[2:]))
				if be.Uint16(p) != code || size%4 != 0 || size+4 > len(p) {
					t.Fatal("bad PDU tag", code)
				}
				if code == 12 && string(p[4:4+size]) != "json" {
					t.Fatal("missing JSON decoder")
				}
				p = p[4+size:]
			}
			var e packetEvent
			if err := json.Unmarshal(p, &e); err != nil {
				t.Fatal(err)
			}
			if e.Format != "efadump/1" || !e.Synthetic || uint64(e.At.UnixNano()) != ns || !validEvent(e.Event) {
				t.Fatal(e)
			}
		}
		b = b[n:]
		blocks++
	}
	if blocks != 8 {
		t.Fatalf("%d blocks", blocks)
	}
}

func TestConvertAndFilters(t *testing.T) {
	var raw, cap bytes.Buffer
	if err := trace.Demo((&output{dst: &raw, json: true}).emit); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"convert", "-w", "-"}, bytes.NewReader(raw.Bytes()), &cap, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cap.Bytes(), demoBytes(t)) {
		t.Fatal("JSON conversion changed events")
	}
	cap.Reset()
	err := run(context.Background(), []string{"convert", "--errors", "--pcapng", "-"}, bytes.NewReader(raw.Bytes()), &cap, io.Discard)
	if err != nil || bytes.Count(cap.Bytes(), []byte(`"format":"efadump/1"`)) != 1 || !bytes.Contains(cap.Bytes(), []byte("rc=-11")) {
		t.Fatal("retry subset", err)
	}
	for _, input := range []string{"", "{}", strings.Replace(raw.String(), `"pid":`, `"rkey":"secret","pid":`, 1),
		strings.Replace(raw.String(), `"driver"`, `"secret"`, 1), strings.Replace(raw.String(), "m18e70", "secret", 1),
		strings.Replace(raw.String(), "2026-01-01", "2500-01-01", 1), strings.TrimSpace(raw.String()) + "{}"} {
		cap.Reset()
		if err := run(context.Background(), []string{"convert", "-w", "-"}, strings.NewReader(input), &cap, io.Discard); err == nil || bytes.Contains(cap.Bytes(), []byte("secret")) {
			t.Fatal("invalid fields passed")
		}
	}
}

func TestCaptureFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "demo.pcapng")
	for i, args := range [][]string{{"demo", "-w", path}, {"demo", "-w", path}, {"demo", "-w", "-", "--json"}} {
		err := run(context.Background(), args, strings.NewReader(""), io.Discard, io.Discard)
		if (i == 0) != (err == nil) {
			t.Fatal(i, err)
		}
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm()&0077 != 0 {
		t.Fatal("file mode", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, demoBytes(t)) {
		t.Fatal("corrupt file", err)
	}
}

func TestExtcapProtocol(t *testing.T) {
	for _, v := range []struct{ args, match string }{
		{"--extcap-version=4.6 --extcap-interfaces", "value=efadump-demo"},
		{"--extcap-interfaces", "value=efadump-live"},
		{"--extcap-interface efadump-live --extcap-dlts", "number=252"},
		{"--extcap-config --extcap-interface efadump-live", "call=--pid"},
	} {
		var b bytes.Buffer
		err := run(context.Background(), strings.Fields(v.args), strings.NewReader(""), &b, io.Discard)
		if err != nil || !strings.Contains(b.String(), v.match) {
			t.Fatal(v, err, b.String())
		}
	}
	path := filepath.Join(t.TempDir(), "regular")
	if err := os.WriteFile(path, []byte("stay"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openFIFO(context.Background(), path); err == nil {
		t.Fatal("accepted regular file")
	}
	if data, _ := os.ReadFile(path); string(data) != "stay" {
		t.Fatal("overwritten file")
	}
}

func TestExtcapFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	received := make(chan []byte, 1)
	go func() { data, _ := os.ReadFile(path); received <- data }()
	args := []string{"--extcap-interface", "efadump-demo", "--capture", "--fifo", path}
	if err := run(ctx, args, strings.NewReader(""), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	select {
	case data := <-received:
		if !bytes.Equal(data, demoBytes(t)) {
			t.Fatal("stream mismatch")
		}
	case <-ctx.Done():
		t.Fatal("blocked reading named pipe")
	}
}

func TestHookCaptureAllowlist(t *testing.T) {
	// Check the whole capture, including PDU metadata and packet comments.
	const input = "private-app-output\n" +
		"libfabric:23:1750000000::efa:ep_data:trace_write():81<trace> buf 0xabcde len 64 addr 1 raddr 987654321 key 0x11111 ctx 0xcdef0\n" +
		"libfabric:24:1750000000::efa:ep_data:trace_read():12<trace> len 512\n" +
		"libfabric:23:1750000001::efa:cq:trace_cq_readerr():101<trace> err 5 (private-message) prov_errno 22 (private-message)\n"
	var b, diag bytes.Buffer
	args := []string{"hook", "--provider", "efa", "--pid", "23", "-w", "-"}
	if err := run(context.Background(), args, strings.NewReader(input), &b, &diag); err != nil {
		t.Fatal(err)
	}
	if bytes.Count(b.Bytes(), []byte(`"format":"efadump/1"`)) != 2 || !strings.Contains(b.String(), "WRITE 64 B") || !strings.Contains(b.String(), "cq_err=5 prov_errno=22") {
		t.Fatal("wrong event or missing summary")
	}
	for _, field := range []string{"private-", "0xabcde", "0x11111", "0xcdef0", "987654321", "raddr", "ctx ", "READ 512 B"} {
		if strings.Contains(b.String(), field) || strings.Contains(diag.String(), field) {
			t.Errorf("unexpected input field %q", field)
		}
	}
}
