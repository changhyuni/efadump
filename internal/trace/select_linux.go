// SPDX-License-Identifier: BSD-2-Clause
//go:build linux && amd64

package trace

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Use the start time from field 22 to catch PID reuse before opening the
// pidfd. The command in parentheses can itself contain spaces and ')'.
func startTime(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return "", err
	}
	i := strings.LastIndexByte(string(data), ')')
	fields := strings.Fields(string(data[i+1:]))
	if i < 0 || len(fields) < 20 {
		return "", errors.New("invalid process stat")
	}
	if _, err = strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", errors.New("invalid process start time")
	}
	return fields[19], nil
}

func (t Target) matches(dir string) bool {
	if t.Comm == "" {
		return true
	}
	b, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil || strings.TrimSuffix(string(b), "\n") != t.Comm {
		return false
	}
	if t.Cgroup == "" {
		return true
	}
	b, err = os.ReadFile(filepath.Join(dir, "cgroup"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "0::"+t.Cgroup {
			return true
		}
	}
	return false
}

func (t Target) recheck(root string) error {
	dir := filepath.Join(root, strconv.Itoa(t.PID))
	start, err := startTime(dir)
	if err != nil || start != t.start || !t.matches(dir) {
		return errors.New("target exited or changed identity before attachment")
	}
	return nil
}

func (t Target) resolve(root string) ([]Target, error) {
	pids := append([]int{t.PID}, t.Additional...)
	if t.Comm != "" {
		pids = nil
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid < 1 || !e.IsDir() {
				continue
			}
			if t.matches(filepath.Join(root, e.Name())) {
				pids = append(pids, pid)
				if len(pids) > t.Expected {
					return nil, errors.New("ambiguous --comm selection, narrow --cgroup or supply explicit PIDs")
				}
			}
		}
		if len(pids) < t.Expected {
			return nil, nil
		}
	}
	var selected []Target
	for _, pid := range pids {
		one := t
		one.PID, one.Additional = pid, nil
		dir := filepath.Join(root, strconv.Itoa(pid))
		start, err := startTime(dir)
		if err != nil {
			return nil, fmt.Errorf("open process %d: %w", pid, err)
		}
		one.start = start
		if err := one.recheck(root); err != nil {
			return nil, err
		}
		selected = append(selected, one)
	}
	return selected, nil
}

func (t Target) selectTargets(ctx context.Context, root string) ([]Target, error) {
	if t.Wait {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.WaitTimeout)
		defer cancel()
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("waiting for --comm: %w", err)
		}
		found, err := t.resolve(root)
		if err != nil {
			return nil, err
		}
		if len(found) > 0 {
			ready := true
			if t.Wait && (t.Layer == "ofi" || t.Layer == "both") {
				for _, one := range found {
					if _, err := mappedLibrary(one.PID, t.Lib); err != nil {
						if !errors.Is(err, errUnmapped) {
							return nil, err
						}
						ready = false
						break
					}
				}
			}
			if ready {
				return found, nil
			}
		}
		if !t.Wait {
			return nil, errors.New("no complete task set found, verify --comm and --cgroup or use --wait")
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for --comm: %w", ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

type synchronizedLog struct {
	sync.Mutex
	w io.Writer
}

func (w *synchronizedLog) Write(p []byte) (int, error) {
	w.Lock()
	defer w.Unlock()
	return w.w.Write(p)
}

type runTarget func(context.Context, Target, time.Duration, func(Event) error, io.Writer) error

// Run an independent PID-filtered collection per rank. Event callbacks and
// writes are serialized. Any failure cancels the other attachments.
func runTargets(ctx context.Context, targets []Target, d time.Duration, emit func(Event) error, log io.Writer, run runTarget) error {
	if len(targets) == 1 {
		return run(ctx, targets[0], d, emit, log)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var first error
	var group sync.WaitGroup
	output := &synchronizedLog{w: log}
	send := func(e Event) error {
		mu.Lock()
		defer mu.Unlock()
		if first == nil {
			if err := emit(e); err != nil {
				first = err
				cancel()
			}
		}
		return first
	}
	for _, t := range targets {
		group.Add(1)
		go func() {
			defer group.Done()
			if err := run(ctx, t, d, send, output); err != nil {
				mu.Lock()
				if first == nil {
					first = err
					cancel()
				}
				mu.Unlock()
			}
		}()
	}
	group.Wait()
	return first
}

// Live selects once. A replacement process is never enrolled automatically.
func Live(ctx context.Context, t Target, d time.Duration, emit func(Event) error, log io.Writer) error {
	// Wireshark supplies a single explicit PID.
	if t.Expected == 0 {
		t.Expected = 1
	}
	if err := t.ValidateSelection(); err != nil {
		return err
	}
	targets, err := t.selectTargets(ctx, "/proc")
	if err != nil {
		return err
	}
	return runTargets(ctx, targets, d, emit, log, liveOne)
}
