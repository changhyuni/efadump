// SPDX-License-Identifier: BSD-2-Clause
//go:build linux && amd64

package trace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTaskSelection(t *testing.T) {
	root := t.TempDir()
	task := func(pid int, name, group string, start int) {
		dir := filepath.Join(root, fmt.Sprint(pid))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for file, data := range map[string]string{
			"comm": name + "\n", "cgroup": "0::" + group + "\n",
			"stat": fmt.Sprintf("%d (test ) comm) R %s%d 0", pid, strings.Repeat("0 ", 18), start),
		} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	task(5, "other", "/job", 300)
	task(6, "all_reduce_perf", "/job", 301)
	task(7, "all_reduce_perf", "/job/other", 302)
	s := Target{Comm: "all_reduce_perf", Expected: 1, Layer: "driver"}
	if _, err := s.resolve(root); err == nil {
		t.Fatal("ambiguous name")
	}
	s.Cgroup = "/job"
	targets, err := s.resolve(root)
	if err != nil || len(targets) != 1 || targets[0].PID != 6 {
		t.Fatal(targets, err)
	}
	task(6, s.Comm, s.Cgroup, 777)
	if targets[0].recheck(root) == nil {
		t.Fatal("PID reuse")
	}
	task(6, s.Comm, "/other", 301)
	if targets[0].recheck(root) == nil {
		t.Fatal("cgroup changed")
	}
	s.Wait = true
	s.WaitTimeout = 5 * time.Millisecond
	if _, err = s.selectTargets(context.Background(), root); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	task(6, s.Comm, s.Cgroup, 778)
	task(8, s.Comm, s.Cgroup, 779)
	s.Expected = 2
	s.WaitTimeout = time.Second
	if targets, err = s.selectTargets(context.Background(), root); err != nil || len(targets) != 2 {
		t.Fatal(targets, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = s.selectTargets(ctx, root); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestMultipleRanks(t *testing.T) {
	targets := []Target{{PID: 2}, {PID: 4}, {PID: 8}}
	run := func(ctx context.Context, v Target, d time.Duration, emit func(Event) error, log io.Writer) error {
		for j := 0; j < 30; j++ {
			fmt.Fprintln(log, v.PID)
			if err := emit(Event{PID: uint32(v.PID)}); err != nil {
				return err
			}
		}
		return nil
	}
	seen := map[uint32]int{}
	var out bytes.Buffer
	err := runTargets(context.Background(), targets, 0, func(e Event) error { seen[e.PID]++; return nil }, &out, run)
	if err != nil || len(seen) != 3 || seen[2] != 30 || seen[4] != 30 || seen[8] != 30 || out.Len() != 180 {
		t.Fatal(err, seen, out.Len())
	}
	n := 0
	stop := errors.New("limit")
	err = runTargets(context.Background(), targets, 0, func(Event) error { n++; return stop }, &out, run)
	if err != stop || n != 1 {
		t.Fatal(n, err)
	}
}

func TestSystemDebugTree(t *testing.T) {
	root := t.TempDir()
	name := filepath.Join(root, ".build-id", "01", "02ff.debug")
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := debugFile(root, []byte{1, 2, 255}); err != nil || got != name {
		t.Fatal(got, err)
	}
	if got, err := debugFile(root, []byte{1, 2, 254}); err != nil || got != "" {
		t.Fatal(got, err)
	}
}
