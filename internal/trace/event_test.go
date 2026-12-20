// SPDX-License-Identifier: BSD-2-Clause
package trace

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestWire(t *testing.T) {
	w := wire{PID: 11, TID: 16, EndNS: 500, ElapsedNS: 40, Op: opWrite, Size: 1024, Bits: lenOK, RC: -11}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, w); err != nil {
		t.Fatal(err)
	}
	ev, err := decode(buf.Bytes(), time.Unix(0, 0), 11)
	if err != nil || ev.Status != "retry" || *ev.Bytes != 1024 || ev.At.UnixNano() != 500 || *ev.CallNS != 40 {
		t.Fatal(ev, err)
	}
	if _, err := decode(buf.Bytes(), time.Time{}, 12); err == nil {
		t.Fatal("wrong PID")
	}
	if _, err := decode(buf.Bytes()[1:], time.Time{}, 11); err == nil {
		t.Fatal("truncated event")
	}
	w.Op = opDMA
	w.RC = 0
	w.Tag = 10
	w.Bits |= accessOK | remoteW | isDMABuf
	e, _ := w.event(time.Time{}, 11)
	if e.MR != "ma" || !e.DMABuf || e.HMEM != "" || e.Remote != "W" || e.Source != "driver" {
		t.Fatal(e)
	}
}
