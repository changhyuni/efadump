// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bytes"
	"context"
	"io"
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
