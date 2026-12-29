// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/changhyuni/efadump/internal/trace"
)

// Replay uses the normalized JSON event as the source of time and metadata.
// TShark can change section endianness, comments and timestamp resolution.
// Never display free-form packet comments, PDU Info or unrelated packet data.
const maxBlock = 1 << 20
const sectionBlock = 0x0a0d0d0a

var errRecord = errors.New("invalid or truncated efadump event")
var errForeign = errors.New("expected efadump/1 events on Wireshark Upper PDU (link type 252)")

func readEvent(p []byte) (trace.Event, error) {
	var e packetEvent
	if len(p) > snapLen {
		return trace.Event{}, errRecord
	}
	// Exported PDU metadata uses network byte order, including inside LE sections.
	for _, want := range []uint16{12, 33, 36, 0} {
		if len(p) < 4 {
			return trace.Event{}, errRecord
		}
		if binary.BigEndian.Uint16(p) != want {
			return trace.Event{}, errForeign
		}
		n := int(binary.BigEndian.Uint16(p[2:]))
		if n%4 != 0 || n > len(p)-4 || (want == 0 && n != 0) {
			return trace.Event{}, errRecord
		}
		if want == 12 && !bytes.Equal(p[4:4+n], []byte("json")) {
			return trace.Event{}, errForeign
		}
		p = p[4+n:]
	}
	d := json.NewDecoder(bytes.NewReader(p))
	d.DisallowUnknownFields()
	if d.Decode(&e) != nil || d.Decode(new(any)) != io.EOF || e.Format != captureFormat || !validEvent(e.Event) {
		return trace.Event{}, errRecord
	}
	e.At = e.At.UTC()
	return e.Event, nil
}

func readCapture(r io.Reader, o *output) error {
	rbuf := bufio.NewReader(r)
	magic, err := rbuf.Peek(4)
	if err != nil {
		return fmt.Errorf("missing capture header: %w", err)
	}
	switch binary.LittleEndian.Uint32(magic) {
	case sectionBlock:
		return readNG(rbuf, o)
	case 0xa1b2c3d4, 0xa1b23c4d:
		return readClassic(rbuf, binary.LittleEndian, o)
	case 0xd4c3b2a1, 0x4d3cb2a1:
		return readClassic(rbuf, binary.BigEndian, o)
	default:
		return errors.New("unknown capture format, use -r with efadump pcapng or pcap")
	}
}

func readClassic(r io.Reader, order binary.ByteOrder, o *output) error {
	var h [24]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	if order.Uint16(h[4:]) != 2 || order.Uint16(h[6:]) != 4 || order.Uint32(h[20:]) != linkExportedPDU {
		return errForeign
	}
	snap := order.Uint32(h[16:])
	buf := make([]byte, snapLen)
	for i := 1; ; i++ {
		_, err := io.ReadFull(r, h[:16])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("pcap header %d: %w", i, err)
		}
		n := order.Uint32(h[8:])
		if n == 0 || n > snapLen || n > snap || n != order.Uint32(h[12:]) {
			return fmt.Errorf("pcap record %d: %w", i, errRecord)
		}
		if _, err = io.ReadFull(r, buf[:n]); err != nil {
			return fmt.Errorf("pcap record %d: %w", i, err)
		}
		ev, err := readEvent(buf[:n])
		if err != nil {
			return fmt.Errorf("pcap record %d: %w", i, err)
		}
		if err = o.emitRecord(ev, n); err != nil {
			return err
		}
	}
}

func readNG(r io.Reader, o *output) error {
	var order binary.ByteOrder
	var head [12]byte
	var buf []byte
	var links []uint16
	haveLink := false
	for index := 1; ; index++ {
		_, err := io.ReadFull(r, head[:])
		if err == io.EOF {
			if !haveLink {
				return errForeign
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("pcapng header %d: %w", index, err)
		}
		if binary.LittleEndian.Uint32(head[:]) == sectionBlock {
			switch binary.LittleEndian.Uint32(head[8:]) {
			case 0x1a2b3c4d:
				order = binary.LittleEndian
			case 0x4d3c2b1a:
				order = binary.BigEndian
			default:
				return errors.New("bad pcapng byte-order magic")
			}
		}
		if order == nil {
			return errRecord
		}
		kind, n := order.Uint32(head[:]), order.Uint32(head[4:])
		if n < 12 || n%4 != 0 || n > maxBlock {
			return fmt.Errorf("invalid pcapng block %d length", index)
		}
		if uint32(cap(buf)) < n {
			buf = make([]byte, n)
		}
		buf = buf[:n]
		copy(buf, head[:])
		if _, err = io.ReadFull(r, buf[12:]); err != nil {
			return fmt.Errorf("pcapng block %d: %w", index, err)
		}
		if order.Uint32(buf[n-4:]) != n {
			return fmt.Errorf("pcapng block %d length mismatch", index)
		}
		b := buf[8 : n-4]
		switch kind {
		case sectionBlock:
			if len(b) < 16 || order.Uint16(b[4:]) != 1 {
				return errors.New("invalid pcapng section")
			}
			links = links[:0]
			o.endSection()
		case 1:
			if len(b) < 8 || len(links) >= 4096 {
				return errors.New("invalid or excessive pcapng interface descriptions")
			}
			link := order.Uint16(b)
			links = append(links, link)
			haveLink = haveLink || link == linkExportedPDU
		case 6:
			if len(b) < 20 {
				return errRecord
			}
			id, size := order.Uint32(b), order.Uint32(b[12:])
			if id >= uint32(len(links)) {
				return errors.New("unknown pcapng interface")
			}
			if links[id] != linkExportedPDU {
				return errForeign
			}
			if size == 0 || size > snapLen || size > uint32(len(b)-20) || size != order.Uint32(b[16:]) {
				return errRecord
			}
			ev, err := readEvent(b[20 : 20+size])
			if err != nil {
				return fmt.Errorf("pcapng block %d: %w", index, err)
			}
			if err = o.emitRecord(ev, size); err != nil {
				return err
			}
		case 2, 3:
			return errors.New("expected pcapng enhanced packet blocks")
		}
	}
}

func readInputs(single, list string, stdin io.Reader, o *output) error {
	usedStdin := false
	open := func(path string, handle func(io.Reader) error) error {
		if path == "-" {
			if usedStdin {
				return errors.New("stdin cannot supply two inputs")
			}
			usedStdin = true
			return handle(stdin)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		return handle(f)
	}
	read := func(path string) error {
		o.endSection()
		err := open(path, func(r io.Reader) error { return readCapture(r, o) })
		if err != nil && err != errLimit {
			return fmt.Errorf("read %q: %w", path, err)
		}
		return err
	}
	if list == "" {
		return read(single)
	}
	return open(list, func(r io.Reader) error {
		s := bufio.NewScanner(r)
		count := 0
		for s.Scan() {
			path := strings.TrimSpace(s.Text())
			if path == "" || strings.HasPrefix(path, "#") {
				continue
			}
			if err := read(path); err != nil {
				return err
			}
			count++
		}
		if err := s.Err(); err != nil {
			return err
		}
		if count == 0 {
			return errors.New("empty capture list")
		}
		return nil
	})
}
