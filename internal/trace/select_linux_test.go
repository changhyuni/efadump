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

func TestGroupBoundaries(t *testing.T) {
	const uid = "0d19400c-19c9-4966-b67d-acf300000000"
	s := Target{Comm: "worker", PodUID: uid, Expected: 8}
	if err := s.ValidateSelection(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		"/kubepods/burstable/pod" + uid + "/container": true,
		"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0d19400c_19c9_4966_b67d_acf300000000.slice/cri-containerd-test.scope": true,
		"/kubepods/pod" + uid + "a/container": false,
		"/other/" + uid:                       false, "/pod" + uid + "/../x": false,
	} {
		if s.groupMatches(path) != want {
			t.Fatal(path)
		}
	}
	s.CgroupPrefix = "/jobs/one"
	if s.ValidateSelection() == nil {
		t.Fatal("mixed selectors")
	}
	s.PodUID = ""
	if !s.groupMatches("/jobs/one") || !s.groupMatches("/jobs/one/id") || s.groupMatches("/jobs/one-more") {
		t.Fatal("component boundary")
	}
}

func TestSelectedProbeCookies(t *testing.T) {
	for _, name := range []string{"MR", "SEND", "TSEND", "TRECV", "READ", "WRITE", "RECV"} {
		target := Target{Layer: "both"}
		if err := target.SelectOFI(strings.ToLower(name), nil); err != nil {
			t.Fatal(err)
		}
		var ps []probe
		for symbol, cookie := range providerProbes() {
			ps = append(ps, probe{name: symbol, cookie: cookie})
		}
		selected := target.selectProbes(ps)
		if len(selected) == 0 {
			t.Fatal(name)
		}
		for _, p := range selected {
			if opNames[p.cookie&255] != name {
				t.Fatal(name, p.name)
			}
		}
	}
}

func TestMRPrunesDataProbes(t *testing.T) {
	var ps []probe
	for symbol, cookie := range providerProbes() {
		if family := probeFamily(symbol); family == "base" || family == "rdm" {
			ps = append(ps, probe{name: symbol, cookie: cookie})
		}
	}
	target := Target{Layer: "both"}
	if err := target.SelectOFI("mr", nil); err != nil {
		t.Fatal(err)
	}
	before := len(ps)
	selected := target.selectProbes(ps)
	t.Logf("synthetic base and RDM provider functions with --ofi-ops mr: %d -> %d", before, len(selected))
	if before != 41 || len(selected) != 6 {
		t.Fatalf("unexpected probe set: %v", selected)
	}
}

func TestContainerdPodSelection(t *testing.T) {
	const uid = "0d19400c-19c9-4966-b67d-acf300000000"
	slice := "kubepods-burstable-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice"
	prefix := "/kubepods.slice/kubepods-burstable.slice/"
	path := prefix + slice + ":cri-containerd:" + strings.Repeat("a", 64)
	target := Target{Comm: "all_reduce_perf", PodUID: uid, Expected: 1, Layer: "driver"}
	for path, want := range map[string]bool{
		path:                                             true,
		path + "/child":                                  true,
		"/pod" + uid + ":cri-containerd:test-id":         true,
		prefix + slice + ":cri-containerd:..":            false,
		prefix + slice + ":cri-containerd:a b":           false,
		prefix + slice + ":cri-containerd:":              false,
		prefix + slice + ":cri-containerd:abc:extra":     false,
		prefix + slice + ":other:abc":                    false,
		prefix + slice + "foo:cri-containerd:abc":        false,
		"/pod" + uid + "1:cri-containerd:test":           false,
		"/other:cri-containerd:pod" + uid:                false,
		strings.Replace(path, "0d19400c", "1d19400c", 1): false,
	} {
		if target.groupMatches(path) != want {
			t.Errorf("path %q, want %t", path, want)
		}
	}
	root := t.TempDir()
	dir := filepath.Join(root, "55")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	put := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("comm", target.Comm+"\n")
	put("stat", "55 (test) R "+strings.Repeat("0 ", 18)+"300 0")
	check := func(hint string) {
		t.Helper()
		for _, wait := range []bool{false, true} {
			c := target
			c.Wait, c.WaitTimeout = wait, 15*time.Millisecond
			_, err := c.selectTargets(context.Background(), root)
			if err == nil || !strings.Contains(err.Error(), hint) || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), uid) || wait && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("wait=%v hint=%q error=%v", wait, hint, err)
			}
		}
	}
	check("without a usable cgroup v2 path")
	put("cgroup", "0::/\n")
	check("without a usable cgroup v2 path")
	put("cgroup", "0::/private-other-pod\n")
	check("matched --comm outside the selected Pod")
	put("cgroup", "0::"+path+"\n")
	pids, err := target.selectTargets(context.Background(), root)
	if err != nil || len(pids) != 1 || pids[0].PID != 55 {
		t.Fatal(err, pids)
	}
	target.Expected = 2
	check("selected 1 of 2")
	put("cgroup", "0::/private-other-pod\n")
	if pids[0].recheck(root) == nil {
		t.Fatal("changed cgroup matched")
	}
	put("comm", "other\n")
	check("no matching --comm visible")
}
