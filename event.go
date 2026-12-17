package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// This is the complete output allowlist. No arbitrary input text is forwarded.
type Event struct {
	At         time.Time `json:"time"`
	Source     string    `json:"source"`
	Provider   string    `json:"provider"`
	PID        uint32    `json:"pid"`
	TID        uint32    `json:"tid,omitempty"`
	Op         string    `json:"op"`
	Bytes      *uint64   `json:"bytes,omitempty"`
	Status     string    `json:"status"`
	RC         *int32    `json:"rc,omitempty"`
	CallNS     *uint64   `json:"call_ns,omitempty"`
	MR         string    `json:"mr,omitempty"`
	Remote     string    `json:"remote,omitempty"`
	HMEM       string    `json:"hmem,omitempty"`
	DMABuf     bool      `json:"dmabuf,omitempty"`
	Incomplete bool      `json:"incomplete,omitempty"`
	CQErr      int32     `json:"cq_err,omitempty"`
	ProvErr    int32     `json:"prov_errno,omitempty"`
	Synthetic  bool      `json:"synthetic,omitempty"`
}

const (
	opReg = 1 + iota
	opDMA
	opDereg
	opMR
	opWrite
	opRead
	opSend
	opRecv
	opTSend
	opTRecv
)

var opNames = [...]string{"", "MR_REG", "MR_DMABUF", "MR_DEREG", "MR", "WRITE", "READ", "SEND", "RECV", "TSEND", "TRECV"}
var hmem = [...]string{"SYSTEM", "CUDA", "ROCR", "ZE", "NEURON", "SYNAPSEAI"}

const (
	lenOK = 1 << iota
	accessOK
	remoteR
	remoteW
	ifaceOK
	isDMABuf
	incomplete
)

type wire struct {
	EndNS, ElapsedNS, Size, Tag uint64
	PID, TID                    uint32
	RC                          int32
	Op, Bits, Iface             uint32
}

func permission(read, write bool) string {
	switch {
	case read && write:
		return "RW"
	case read:
		return "R"
	case write:
		return "W"
	}
	return "none"
}
func decode(raw []byte, boot time.Time, target uint32) (Event, error) {
	var w wire
	if len(raw) != 56 || binary.Size(w) != 56 {
		return Event{}, fmt.Errorf("unexpected record size %d", len(raw))
	}
	if _, err := binary.Decode(raw, binary.LittleEndian, &w); err != nil {
		return Event{}, err
	}
	return w.event(boot, target)
}
func (w wire) event(boot time.Time, target uint32) (Event, error) {
	if target == 0 || w.PID != target || w.Op == 0 || w.Op >= uint32(len(opNames)) {
		return Event{}, fmt.Errorf("unexpected PID or operation in BPF record")
	}
	e := Event{At: boot.Add(time.Duration(w.EndNS)).UTC(), Source: "ofi", Provider: "efa", PID: w.PID, TID: w.TID, Op: opNames[w.Op], RC: &w.RC, CallNS: &w.ElapsedNS, Status: "accepted", DMABuf: w.Bits&isDMABuf != 0, Incomplete: w.Bits&incomplete != 0}
	if w.Op <= opDereg {
		e.Source = "driver"
	}
	if w.Op <= opMR {
		e.Status = "ok"
	}
	if w.RC == -11 {
		e.Status = "retry"
	} else if w.RC < 0 {
		e.Status = "error"
	}
	if w.Bits&lenOK != 0 {
		e.Bytes = &w.Size
	}
	if w.Bits&accessOK != 0 {
		e.Remote = permission(w.Bits&remoteR != 0, w.Bits&remoteW != 0)
	}
	if w.Bits&ifaceOK != 0 {
		if w.Iface < uint32(len(hmem)) {
			e.HMEM = hmem[w.Iface]
		} else {
			e.HMEM = "unknown"
		}
	}
	if w.Tag != 0 && w.Op <= opDereg {
		e.MR = fmt.Sprintf("m%x", w.Tag)
	}
	return e, nil
}

type output struct {
	capture                               *captureWriter
	dst                                   io.Writer
	json, errorsOnly                      bool
	min                                   uint64
	seen, shown, retries, failed, partial uint64
}

func (o *output) emit(e Event) error {
	o.seen++
	failed := e.Status == "error" || e.Status == "retry"
	if e.Status == "error" {
		o.failed++
	}
	if e.Status == "retry" {
		o.retries++
	}
	if e.Incomplete {
		o.partial++
	}
	if !failed && (o.errorsOnly || (o.min > 0 && (e.Bytes == nil || *e.Bytes < o.min))) {
		return nil
	}
	o.shown++
	if o.capture != nil {
		return o.capture.event(e)
	}
	if o.json {
		return json.NewEncoder(o.dst).Encode(e)
	}
	b := "?"
	if e.Bytes != nil {
		b = fmt.Sprint(*e.Bytes)
	}
	pid := fmt.Sprint(e.PID)
	if e.TID != 0 {
		pid += fmt.Sprintf("/%d", e.TID)
	}
	ts := e.At.UTC().Format("15:04:05.000000Z")
	if e.Source == "hook" {
		ts = e.At.UTC().Format("15:04:05Z")
	}
	row := fmt.Sprintf("%s %-6s %-10s %-11s %-10s %9s B  %s", ts, e.Source, e.Provider, pid, e.Op, b, e.Status)
	if e.Synthetic {
		row = "DEMO " + row
	}
	if e.RC != nil && *e.RC != 0 {
		row += fmt.Sprintf(" rc=%d", *e.RC)
	}
	if e.CallNS != nil {
		row += fmt.Sprintf(" call=%.2fus", float64(*e.CallNS)/1e3)
	}
	if e.Remote != "" {
		row += " remote=" + e.Remote
	}
	if e.HMEM != "" {
		row += " hmem=" + e.HMEM
	}
	if e.DMABuf {
		row += " dmabuf"
	}
	if e.MR != "" {
		row += " mr=" + e.MR
	}
	if e.CQErr != 0 {
		row += fmt.Sprintf(" cq_err=%d", e.CQErr)
	}
	if e.ProvErr != 0 {
		row += fmt.Sprintf(" prov_errno=%d", e.ProvErr)
	}
	if e.Incomplete {
		row += " incomplete"
	}
	_, err := fmt.Fprintln(o.dst, row)
	return err
}
func (o *output) summarize(dst io.Writer) {
	fmt.Fprintf(dst, "events=%d shown=%d retry=%d errors=%d incomplete=%d\n", o.seen, o.shown, o.retries, o.failed, o.partial)
}
func demo(o *output) error {
	boot := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	const rw = lenOK | accessOK | remoteR | remoteW | isDMABuf
	for _, w := range []wire{
		{EndNS: 102000, ElapsedNS: 72000, Op: opDMA, Bits: rw, Size: 8388608, Tag: 102000},
		{EndNS: 121000, ElapsedNS: 103000, Op: opMR, Bits: rw | ifaceOK, Iface: 1, Size: 8388608},
		{EndNS: 304000, ElapsedNS: 3100, Op: opWrite, Bits: lenOK, Size: 1048576, RC: -11},
		{EndNS: 325000, ElapsedNS: 2400, Op: opWrite, Bits: lenOK, Size: 1048576},
		{EndNS: 409000, ElapsedNS: 1700, Op: opSend, Bits: lenOK, Size: 128},
		{EndNS: 3800000, ElapsedNS: 18400, Op: opDereg, Bits: rw, Size: 8388608, Tag: 102000},
	} {
		w.PID, w.TID = 4242, 4245
		e, err := w.event(boot, w.PID)
		if err != nil {
			return err
		}
		e.Synthetic = true
		if err := o.emit(e); err != nil {
			return err
		}
	}
	return nil
}
