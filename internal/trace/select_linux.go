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

// A prefix selects a subtree, never a sibling with a similar name.
// Kubelet uses pod<uuid> with cgroupfs and a .slice with systemd.
func (t Target) groupMatches(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	switch {
	case t.Cgroup != "":
		return path == t.Cgroup
	case t.CgroupPrefix != "":
		return path == t.CgroupPrefix || strings.HasPrefix(path, t.CgroupPrefix+"/")
	case t.PodUID != "":
		slice := "-pod" + strings.ReplaceAll(t.PodUID, "-", "_") + ".slice"
		for _, component := range strings.Split(path, "/") {
			// Some runtimes expose the OCI slice:prefix:name triplet
			// as a single component. Only strip a complete containerd suffix.
			base, id, triplet := strings.Cut(component, ":cri-containerd:")
			if strings.Contains(base, ":") || triplet && (id == "" || id == "." || id == ".." || strings.ContainsAny(id, ": \t\r\n")) {
				continue
			}
			if base == "pod"+t.PodUID || strings.HasPrefix(base, "kubepods-") && strings.HasSuffix(base, slice) {
				return true
			}
		}
		return false
	}
	return true
}

type taskMatch uint8

const (
	differentName taskMatch = iota
	groupUnavailable
	outsideGroup
	taskSelected
)

func (t Target) match(dir string) taskMatch {
	if t.Comm == "" {
		return taskSelected
	}
	b, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil || strings.TrimSuffix(string(b), "\n") != t.Comm {
		return differentName
	}
	if t.Cgroup == "" && t.CgroupPrefix == "" && t.PodUID == "" {
		return taskSelected
	}
	b, err = os.ReadFile(filepath.Join(dir, "cgroup"))
	if err != nil {
		return groupUnavailable
	}
	for _, line := range strings.Split(string(b), "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		if path == "/" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return groupUnavailable
		}
		if t.groupMatches(path) {
			return taskSelected
		}
		return outsideGroup
	}
	return groupUnavailable
}

// Keep aggregate counts only. Other workloads' paths and PIDs stay private.
type incompleteSelection struct {
	selected, expected, outside, unavailable int
	pod                                      bool
}

func (s *incompleteSelection) Error() string {
	msg := fmt.Sprintf("selected %d of %d expected tasks", s.selected, s.expected)
	switch {
	case s.outside > 0 && s.pod:
		msg += fmt.Sprintf(", %d matched --comm outside the selected Pod, check --pod-uid and the host cgroup view", s.outside)
	case s.outside > 0:
		msg += fmt.Sprintf(", %d matched --comm outside the selected cgroup, check the cgroup path", s.outside)
	case s.selected > 0:
		msg += ", check --expect-pids and rank startup"
	case s.unavailable == 0:
		msg += ", no matching --comm visible, check the task name and host PID namespace"
	}
	if s.unavailable > 0 {
		msg += fmt.Sprintf(", %d matched --comm without a usable cgroup v2 path, check procfs access and the cgroup namespace", s.unavailable)
	}
	return msg
}

func (t Target) recheck(root string) error {
	dir := filepath.Join(root, strconv.Itoa(t.PID))
	start, err := startTime(dir)
	if err != nil || start != t.start || t.match(dir) != taskSelected {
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
		missing := &incompleteSelection{expected: t.Expected, pod: t.PodUID != ""}
		for _, e := range entries {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid < 1 || !e.IsDir() {
				continue
			}
			switch t.match(filepath.Join(root, e.Name())) {
			case outsideGroup:
				missing.outside++
			case groupUnavailable:
				missing.unavailable++
			case taskSelected:
				pids = append(pids, pid)
				if len(pids) > t.Expected {
					return nil, errors.New("ambiguous --comm selection, narrow the cgroup or supply explicit PIDs")
				}
			}
		}
		if len(pids) < t.Expected {
			missing.selected = len(pids)
			return nil, missing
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
	var missing *incompleteSelection
	libraryPending := false
	waitError := func(err error) error {
		if libraryPending {
			return fmt.Errorf("matched --comm but no matching libfabric or EFA provider mapping on at least one target, check for a Socket run or --lib mismatch: %w", err)
		}
		if missing != nil {
			return fmt.Errorf("waiting for --comm: %v: %w", missing, err)
		}
		return fmt.Errorf("waiting for --comm: %w", err)
	}
	if t.Wait {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.WaitTimeout)
		defer cancel()
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, waitError(err)
		}
		found, err := t.resolve(root)
		if err != nil && !errors.As(err, &missing) {
			return nil, err
		}
		if err != nil && !t.Wait {
			return nil, fmt.Errorf("%w. Use --wait to allow for startup", err)
		}
		libraryPending = false
		if err == nil {
			ready := true
			if t.Wait && (t.Layer == "ofi" || t.Layer == "both") {
				for _, one := range found {
					if _, err := mappedLibrary(one.PID, t.Lib); err != nil {
						if !errors.Is(err, errUnmapped) {
							return nil, err
						}
						libraryPending = true
						ready = false
						break
					}
				}
			}
			if ready {
				return found, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, waitError(ctx.Err())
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

type runTarget[T any] func(context.Context, Target, time.Duration, func(T) error, io.Writer) error

// Run an independent PID-filtered collection per rank. Event callbacks and
// writes are serialized. Any failure cancels the other attachments.
func runTargets[T any](ctx context.Context, targets []Target, d time.Duration, emit func(T) error, log io.Writer, run runTarget[T]) error {
	if len(targets) == 1 {
		return run(ctx, targets[0], d, emit, log)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var first error
	var group sync.WaitGroup
	output := &synchronizedLog{w: log}
	send := func(e T) error {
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

// Warn once per capture, after operation filters but before waiting for ranks.
// An unset operation list selects all supported OFI probes.
func (t Target) warnOFI(log io.Writer) {
	if t.Layer != "ofi" && t.Layer != "both" {
		return
	}
	if len(t.ofiOps) == 1 && t.ofiOps[0] == opNames[opMR] {
		return
	}
	scope := "OFI data probes"
	if len(t.ofiOps) == 0 || len(t.ofiOps) == len(opNames[opMR:]) {
		scope = "full OFI tracing"
	}
	fmt.Fprintf(log, "warning: %s can reduce workload throughput and drop trace events. Use --ofi-ops mr for registrations only.\n", scope)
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
	t.warnOFI(log)
	targets, err := t.selectTargets(ctx, "/proc")
	if err != nil {
		return err
	}
	return runTargets(ctx, targets, d, emit, log, liveOne)
}
