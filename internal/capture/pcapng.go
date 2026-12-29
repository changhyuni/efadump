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
	"regexp"
	"strings"
	"time"

	"github.com/changhyuni/efadump/internal/trace"
	"github.com/changhyuni/efadump/internal/version"
)

// The file contains attributed events, never fabricated Ethernet/IP frames.
// pcapng blocks are little-endian; the Exported PDU TLVs are network byte order.
const (
	linkExportedPDU = 252
	captureFormat   = "efadump/1"
	snapLen         = 65535
)

type captureWriter struct{ dst io.Writer }
type packetEvent struct {
	Format string `json:"format"`
	trace.Event
}

func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func option(b []byte, code uint16, value []byte) []byte {
	b = binary.LittleEndian.AppendUint16(b, code)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(value)))
	return pad4(append(b, value...))
}

func pduString(b []byte, code uint16, value string) []byte {
	// In Exported PDUs the TLV length includes any string padding.
	v := pad4([]byte(value))
	b = binary.BigEndian.AppendUint16(b, code)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

func (w captureWriter) block(kind uint32, body []byte) error {
	size := uint32(12 + len(body))
	b := make([]byte, 0, size)
	b = binary.LittleEndian.AppendUint32(b, kind)
	b = binary.LittleEndian.AppendUint32(b, size)
	b = append(b, body...)
	b = binary.LittleEndian.AppendUint32(b, size)
	n, err := w.dst.Write(b)
	if n != len(b) && err == nil {
		return io.ErrShortWrite
	}
	return err
}

func (w captureWriter) header() error {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, 0x1a2b3c4d)
	b = le.AppendUint16(b, 1)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint64(b, ^uint64(0))
	b = option(b, 4, []byte("efadump "+version.Current))
	b = option(b, 1, []byte("Function and completion events. Frame lengths describe event records. See JSON bytes for request sizes."))
	if err := w.block(0x0a0d0d0a, option(b, 0, nil)); err != nil {
		return err
	}
	b = le.AppendUint16(nil, linkExportedPDU)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, snapLen)
	b = option(b, 2, []byte("efadump.events"))
	b = option(b, 3, []byte("efadump event metadata"))
	b = option(b, 9, []byte{9}) // decimal nanoseconds
	return w.block(1, option(b, 0, nil))
}

func readableBytes(n uint64) string {
	for _, u := range []struct {
		size uint64
		name string
	}{{1 << 30, "GiB"}, {1 << 20, "MiB"}, {1 << 10, "KiB"}} {
		if n >= u.size && n%u.size == 0 {
			return fmt.Sprintf("%d %s", n/u.size, u.name)
		}
	}
	return fmt.Sprintf("%d B", n)
}

func eventInfo(e trace.Event) string {
	var s strings.Builder
	if e.Synthetic {
		s.WriteString("[DEMO] ")
	}
	s.WriteString(e.Op)
	if e.Bytes != nil {
		fmt.Fprintf(&s, " %s", readableBytes(*e.Bytes))
	}
	fmt.Fprintf(&s, " | %s", strings.ToUpper(e.Status))
	if e.RC != nil && *e.RC != 0 {
		fmt.Fprintf(&s, " rc=%d", *e.RC)
	}
	if e.CQErr != 0 {
		fmt.Fprintf(&s, " cq_err=%d", e.CQErr)
	}
	if e.ProvErr != 0 {
		fmt.Fprintf(&s, " prov_errno=%d", e.ProvErr)
		if name, _ := e.CompletionHint(); name != "" {
			fmt.Fprintf(&s, " (%s)", name)
		}
	}
	fmt.Fprintf(&s, " | pid=%d %s/%s", e.PID, e.Provider, e.Source)
	if e.HMEM != "" {
		fmt.Fprintf(&s, " %s", e.HMEM)
	}
	if e.DMABuf {
		s.WriteString(" DMA-BUF")
	}
	if e.Remote != "" {
		fmt.Fprintf(&s, " remote=%s", e.Remote)
	}
	if e.MR != "" {
		fmt.Fprintf(&s, " mr=%s", e.MR)
	}
	if e.CallNS != nil {
		fmt.Fprintf(&s, " call=%.2f us", float64(*e.CallNS)/1000)
	}
	if e.Incomplete {
		s.WriteString(" [incomplete]")
	}
	return s.String()
}

var tagPattern = regexp.MustCompile(`^m[0-9a-f]{1,16}$`)

func validEvent(e trace.Event) bool {
	if e.PID == 0 || e.PID > 1<<31-1 || e.TID > 1<<31-1 || e.At.Before(time.Unix(0, 0)) || e.At.After(time.Unix(0, 1<<63-1)) {
		return false
	}
	if !validSource(e.Source) || !validProvider[e.Provider] {
		return false
	}
	if !trace.KnownOp(e.Op) {
		return false
	}
	if !validStatus(e.Status) {
		return false
	}
	if !validRemote(e.Remote) {
		return false
	}
	if !validHMEM(e.HMEM) {
		return false
	}
	return e.MR == "" || tagPattern.MatchString(e.MR)
}

// Rebuild the entire Upper PDU from allowlisted fields. In particular, -XX
// must never forward untrusted input TLVs, extra JSON or free-form comments.
func eventPDU(e trace.Event) ([]byte, string, error) {
	if !validEvent(e) {
		return nil, "", errors.New("unsupported event fields or timestamp")
	}
	e.At = e.At.UTC()
	payload, err := json.Marshal(packetEvent{captureFormat, e})
	if err != nil {
		return nil, "", err
	}
	label := "EFA"
	if e.Provider != "efa" && e.Provider != "efa-direct" {
		label = "OFI"
	}
	info := eventInfo(e)
	p := pduString(nil, 12, "json")
	p = pduString(p, 33, label)
	p = pduString(p, 36, info)
	p = append(p, 0, 0, 0, 0)
	p = append(p, payload...)
	if len(p) > snapLen {
		return nil, "", errors.New("event exceeds capture snap length")
	}
	return p, info, nil
}

func (w captureWriter) event(e trace.Event) error {
	p, info, err := eventPDU(e)
	if err != nil {
		return err
	}
	// Enhanced Packet Block lengths describe the metadata PDU, not RDMA bytes.
	ns := uint64(e.At.UnixNano())
	le := binary.LittleEndian
	b := le.AppendUint32(nil, 0)
	b = le.AppendUint32(b, uint32(ns>>32))
	b = le.AppendUint32(b, uint32(ns))
	b = le.AppendUint32(b, uint32(len(p)))
	b = le.AppendUint32(b, uint32(len(p)))
	b = pad4(append(b, p...))
	b = option(b, 1, []byte("efadump | "+info))
	return w.block(6, option(b, 0, nil))
}

// Only accept one known, flat trace.Event per line. Never forward source JSON bytes:
// a capture is always re-encoded from the same typed fields as a live event.
func convert(in io.Reader, o *output) error {
	s := bufio.NewScanner(in)
	s.Buffer(make([]byte, 1024), 1<<16)
	line := 0
	for s.Scan() {
		line++
		if len(bytes.TrimSpace(s.Bytes())) == 0 {
			continue
		}
		var e trace.Event
		d := json.NewDecoder(bytes.NewReader(s.Bytes()))
		d.DisallowUnknownFields()
		if d.Decode(&e) != nil || d.Decode(new(any)) != io.EOF || !validEvent(e) {
			return fmt.Errorf("invalid efadump JSON event at line %d", line)
		}
		if err := o.emit(e); err != nil {
			return err
		}
	}
	if s.Err() != nil {
		return errors.New("JSON stream failed or a row exceeded 64 KiB")
	}
	if o.seen == 0 {
		return errors.New("no event rows to convert")
	}
	return nil
}

func withCapture(path string, o *output, produce func() error) (err error) {
	if r := o.rotate; r != nil {
		o.capture = r
		defer func() { err = errors.Join(err, r.close()) }()
		return produce()
	}
	if path == "" {
		return produce()
	}
	out := o.dst
	if path != "-" {
		f, x := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if x != nil {
			return x
		}
		defer func() { err = errors.Join(err, f.Close()) }()
		out = f
	}
	writer := &captureWriter{out}
	o.capture = writer
	if err = writer.header(); err != nil {
		return err
	}
	return produce()
}
