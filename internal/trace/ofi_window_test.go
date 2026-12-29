// SPDX-License-Identifier: BSD-2-Clause
//go:build linux && amd64

package trace

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// Run only from the privileged verifier test. A private child calls a
// return-only marker once per command. This makes the attach and detach
// windows deterministic without relying on the speed of a busy process.
func testOFIWindow(t *testing.T) {
	const source = `
#include <unistd.h>
__attribute__((noinline)) int marker(void) { return 0; }
__attribute__((noinline)) int efa_rdm_rma_write(void *ep, void *buf, unsigned long len) {
    return len == 64 ? 0 : -1;
}
int main(void) {
    char c;
    while (read(0, &c, 1) == 1) {
        if (marker() || efa_rdm_rma_write(0, 0, 64)) return 1;
        if (write(1, &c, 1) != 1) return 2;
    }
    return 0;
}`
	path := filepath.Join(t.TempDir(), "ofi-window")
	cc := exec.Command("cc", "-O0", "-fPIE", "-pie", "-x", "c", "-", "-o", path)
	cc.Stdin = strings.NewReader(source)
	if out, err := cc.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v %s", err, out)
	}
	image := providerImage{path: path, name: "ofi-window"}
	inspection, err := image.inspect("")
	if err != nil || len(inspection.probes) != 1 {
		t.Fatalf("inspect fixture: %v %+v", err, inspection.probes)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, path)
	in, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); child.Wait() }()
	pid := child.Process.Pid
	step := func() {
		t.Helper()
		if _, err := in.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		var ack [1]byte
		if _, err := io.ReadFull(out, ack[:]); err != nil {
			t.Fatal(err)
		}
	}
	step() // Ensure the child has entered its command loop.
	spec, err := loadSpec(uint32(pid), false, true)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(loadError(err, true))
	}
	defer c.Close()
	r, err := ringbuf.NewReader(c.Maps["events"])
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ex, err := link.OpenExecutable(path)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := ex.UretprobeMulti([]string{"marker"}, c.Programs["u_leave"],
		&link.UprobeMultiOptions{PID: uint32(pid), Cookies: []uint64{opWrite}})
	if err != nil {
		t.Fatal(err)
	}
	defer marker.Close()

	check := func(phase uint32, attach, active, detach int) {
		t.Helper()
		var got uint32
		if err := c.Variables["ofi_phase"].Get(&got); err != nil || got != phase {
			t.Fatalf("phase=%d want=%d err=%v", got, phase, err)
		}
		step()
		var log bytes.Buffer
		reportIssues(c, &log, pid)
		want := fmt.Sprintf("ring_dropped=0 map_failures=0 orphan_exits=%d bad_metadata=0 stale_calls=0 ofi_attach_orphans=%d ofi_detach_orphans=%d pid=%d\n", active, attach, detach, pid)
		if log.String() != want {
			t.Fatalf("phase %d: got %q want %q", phase, log.String(), want)
		}
	}

	check(ofiAttaching, 1, 0, 0)
	var ls links
	defer ls.close()
	if err := ls.provider(c, pid, image, inspection.probes, io.Discard); err != nil {
		t.Fatal(err)
	}
	check(ofiActive, 1, 1, 0)
	ls.close()
	check(ofiDetaching, 1, 1, 1)

	r.SetDeadline(time.Now().Add(time.Second))
	rec, err := r.Read()
	if err != nil {
		t.Fatal(err)
	}
	event, err := decode(rec.RawSample, time.Time{}, uint32(pid))
	if err != nil || event.Op != "WRITE" || event.Bytes == nil || *event.Bytes != 64 || r.AvailableBytes() != 0 {
		t.Fatalf("expected one matched WRITE, got %+v, err=%v", event, err)
	}
}
