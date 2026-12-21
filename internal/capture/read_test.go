// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"testing"

	"github.com/changhyuni/efadump/internal/testutil"
)

func firstPDU(t *testing.T) []byte {
	t.Helper()
	b := demoBytes(t)
	for i := 0; i < 2; i++ {
		b = b[binary.LittleEndian.Uint32(b[4:]):]
	}
	return b[28 : 28+binary.LittleEndian.Uint32(b[20:])]
}

func ngSection(order binary.AppendByteOrder, p []byte) []byte {
	// Minimal section without options. The exported PDU has its own byte order.
	var b []byte
	block := func(kind uint32, body []byte) {
		n := uint32(len(body) + 12)
		b = order.AppendUint32(b, kind)
		b = order.AppendUint32(b, n)
		b = append(b, body...)
		b = order.AppendUint32(b, n)
	}
	header := order.AppendUint32(nil, 0x1a2b3c4d)
	header = order.AppendUint16(header, 1)
	header = order.AppendUint16(header, 0)
	block(sectionBlock, order.AppendUint64(header, ^uint64(0)))
	link := order.AppendUint16(nil, 252)
	block(1, order.AppendUint32(order.AppendUint16(link, 0), snapLen))
	record := order.AppendUint32(make([]byte, 12), uint32(len(p)))
	record = order.AppendUint32(record, uint32(len(p)))
	block(6, pad4(append(record, p...)))
	return b
}

func TestCaptureByteOrders(t *testing.T) {
	p := firstPDU(t)
	var sections []byte
	for _, order := range []binary.AppendByteOrder{binary.BigEndian, binary.LittleEndian} {
		sections = append(sections, ngSection(order, p)...)
		for _, magic := range []uint32{0xa1b2c3d4, 0xa1b23c4d} {
			b := order.AppendUint32(nil, magic)
			b = order.AppendUint16(b, 2)
			b = order.AppendUint16(b, 4)
			b = order.AppendUint32(append(b, make([]byte, 8)...), snapLen)
			b = order.AppendUint32(b, 252)
			b = order.AppendUint32(append(b, make([]byte, 8)...), uint32(len(p)))
			b = order.AppendUint32(b, uint32(len(p)))
			b = append(b, p...)
			if got, _ := testutil.Run(t, run, b, "-r-", "--count"); got != "1\n" {
				t.Fatal(got)
			}
			for _, at := range []int{7, 25, len(b) - 1} {
				if err := readCapture(bytes.NewReader(b[:at]), &output{dst: io.Discard}); err == nil {
					t.Fatal(at)
				}
			}
		}
	}
	got, log := testutil.Run(t, run, sections, "-r-", "--count", "--mr-summary", "driver")
	if got != "2\n" || !bytes.Contains([]byte(log), []byte("mr_unpaired=2")) {
		t.Fatal(got, log)
	}
}

func TestRejectCorruptCaptures(t *testing.T) {
	b := ngSection(binary.LittleEndian, firstPDU(t))
	fail := func(name string, p []byte) {
		t.Helper()
		if err := readCapture(bytes.NewReader(p), &output{dst: io.Discard}); err == nil {
			t.Fatal("accepted", name)
		}
	}
	fail("empty", nil)
	fail("unknown header", []byte("other"))
	fail("short", b[:len(b)-1])
	fail("unexpected field", bytes.ReplaceAll(b, []byte("\"pid\":"), []byte("\"xyz\":")))
	fail("schema", bytes.ReplaceAll(b, []byte("efadump/1"), []byte("efadump/9")))
	for offset, value := range map[int]uint32{4: 8, 8: 0, 24: 777, 36: 1, 52: maxBlock + 4, 56: 1, 68: 1, 72: 32, 76: 0, len(b) - 4: 0} {
		bad := bytes.Clone(b)
		binary.LittleEndian.PutUint32(bad[offset:], value)
		fail("bad header", bad)
	}
	// A requested match limit must stop before trailing garbage or stream EOF.
	got, _ := testutil.Run(t, run, append(b, 1, 2, 3), "-r-", "-c1", "--count")
	if got != "1\n" {
		t.Fatal(got)
	}
}

func TestNeverEchoPDUInfo(t *testing.T) {
	b := demoBytes(t)
	updated := bytes.ReplaceAll(b, []byte("RETRY"), []byte("TOKEN"))
	if bytes.Equal(b, updated) {
		t.Fatal("missing fixture label")
	}
	for _, args := range [][]string{{"-r-", "-A"}, {"-r-", "--json"}, {"-r-", "-w-"}} {
		got, log := testutil.Run(t, run, updated, args...)
		if bytes.Contains([]byte(got+log), []byte("TOKEN")) {
			t.Fatal("untyped info escaped")
		}
	}
}

func FuzzReadCapture(f *testing.F) {
	data, err := os.ReadFile("../../examples/efadump-demo.pcapng")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte{0xd4, 0xc3, 0xb2, 0xa1})
	f.Fuzz(func(t *testing.T, b []byte) { _ = readCapture(bytes.NewReader(b), &output{countOnly: true}) })
}
