// SPDX-License-Identifier: BSD-2-Clause
package host

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testPort(t *testing.T, root, name, driver string) string {
	t.Helper()
	dir := filepath.Join(root, name, "ports", "1", "hw_counters")
	for _, p := range []string{dir, filepath.Join(root, name, "device")} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../../drivers/"+driver, filepath.Join(root, name, "device", "driver")); err != nil {
		t.Fatal(err)
	}
	for _, m := range portMetrics {
		if err := os.WriteFile(filepath.Join(dir, m), []byte("100\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestMultiPortCounters(t *testing.T) {
	root := t.TempDir()
	testPort(t, root, "dev1", "efa")
	testPort(t, root, "dev2", "efa")
	testPort(t, root, "dev3", "other")
	for _, args := range [][]string{{"--device", "dev1", "--device", "dev2"}, {"--all-efa"}} {
		fs := flag.NewFlagSet("counters", flag.ContinueOnError)
		var cfg counterConfig
		cfg.flags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		cfg.samples, cfg.interval = 2, time.Millisecond
		var dst bytes.Buffer
		if err := sampleCounters(context.Background(), root, cfg, &dst, true); err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(&dst)
		for _, dev := range []string{"dev1", "dev2", "dev1", "dev2"} {
			var r counterRow
			if err := dec.Decode(&r); err != nil || r.Device != dev || r.Scope != "port" || len(r.Delta) != 22 || r.WindowNS <= 0 {
				t.Fatal(err, r)
			}
		}
		if dec.More() {
			t.Fatal("unexpected counter data")
		}
	}
	for _, args := range [][]string{{}, {"--device", "x", "--all-efa"}, {"--device", "x", "--device", "x"}} {
		if Counters(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{}) == nil {
			t.Fatal(args)
		}
	}
}

func TestCounterDiscontinuity(t *testing.T) {
	dir := testPort(t, t.TempDir(), "dev", "efa")
	w := counterWindow{device: "dev", dir: dir, port: 1}
	if _, err := w.sample(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "tx_pkts")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rx_pkts"), []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	row, err := w.sample()
	if err != nil || !slices.Equal(row.Reset, []string{"rx_pkts"}) || !slices.Equal(row.Missing, []string{"tx_pkts"}) || len(row.Delta) != 20 {
		t.Fatal(row, err)
	}
	var buf bytes.Buffer
	if err := row.write(&buf, false); err != nil || !strings.Contains(buf.String(), "reset=rx_pkts missing=tx_pkts") {
		t.Fatal(buf.String(), err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tx_pkts"), []byte("250"), 0600); err != nil {
		t.Fatal(err)
	}
	row, err = w.sample()
	if _, ok := row.Delta["tx_pkts"]; ok || err != nil {
		t.Fatal(row, err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := w.sample(); err == nil || !strings.Contains(err.Error(), "dev/1") {
		t.Fatal(err)
	}
}

func TestCounterScopes(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"dev1", "dev2"} {
		testPort(t, root, name, "efa")
		dir := filepath.Join(root, name, "hw_counters")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for _, key := range append(slices.Clone(deviceMetrics), "tx_bytes", "lifespan") {
			if err := os.WriteFile(filepath.Join(dir, key), []byte("0\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg := counterConfig{allEFA: true, port: 1, interval: time.Millisecond, samples: 1}
	for _, mode := range []string{"device", "both"} {
		cfg.scope = mode
		var dst bytes.Buffer
		if err := sampleCounters(context.Background(), root, cfg, &dst, true); err != nil {
			t.Fatal(err)
		}
		perDevice := map[string]int{}
		for _, raw := range bytes.Split(bytes.TrimSpace(dst.Bytes()), []byte("\n")) {
			var row counterRow
			if err := json.Unmarshal(raw, &row); err != nil {
				t.Fatal(err)
			}
			perDevice[row.Device+"/"+row.Scope]++
			switch row.Scope {
			case "port":
				if mode != "both" || row.Port != 1 || len(row.Delta) != 22 {
					t.Fatal(row)
				}
			case "device":
				if len(row.Delta) != 14 || bytes.Contains(raw, []byte(`"port":`)) || row.LifespanMS == nil || *row.LifespanMS != 0 || row.MayBeCached {
					t.Fatal(row)
				}
			default:
				t.Fatal(row)
			}
		}
		for _, dev := range []string{"dev1", "dev2"} {
			if perDevice[dev+"/device"] != 1 || mode == "both" && perDevice[dev+"/port"] != 1 {
				t.Fatal(perDevice)
			}
		}
	}
	if err := os.RemoveAll(filepath.Join(root, "dev2", "hw_counters")); err != nil {
		t.Fatal(err)
	}
	var dst bytes.Buffer
	if err := sampleCounters(context.Background(), root, cfg, &dst, false); err == nil || dst.Len() != 0 {
		t.Fatal("missing device scope produced a partial sweep")
	}
	for _, args := range [][]string{{"--scope", "other"}, {"--scope", "device", "--port", "1"}} {
		err := Counters(context.Background(), append([]string{"--device", "dev1"}, args...), &dst, &dst)
		if err == nil || !strings.Contains(err.Error(), "scope") {
			t.Fatal(args, err)
		}
	}
}

func TestDeviceCounterQuality(t *testing.T) {
	dir := t.TempDir()
	store := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	w := counterWindow{device: "efa0", dir: dir}
	store("reg_mr_err", "4")
	store("create_cq_err", "1")
	store("create_qp_err", "3")
	store("lifespan", "10000")
	if _, err := w.sample(); err != nil {
		t.Fatal(err)
	}
	store("reg_mr_err", "7")
	store("create_cq_err", "0")
	if err := os.Remove(filepath.Join(dir, "create_qp_err")); err != nil {
		t.Fatal(err)
	}
	row, err := w.sample()
	if err != nil || !row.MayBeCached || row.Scope != "device" || row.Delta["reg_mr_err"] != 3 || len(row.Delta) != 1 || !slices.Equal(row.Reset, []string{"create_cq_err"}) || !slices.Equal(row.Missing, []string{"create_qp_err"}) {
		t.Fatal(row, err)
	}
	var dst bytes.Buffer
	if err := row.write(&dst, false); err != nil || !strings.Contains(dst.String(), "device=efa0 ") || !strings.Contains(dst.String(), "may_be_cached=true lifespan_ms=10000 reg_mr_err=+3") {
		t.Fatal(dst.String(), err)
	}
	store("reg_mr_err", "unavailable")
	if _, err := w.sample(); err == nil {
		t.Fatal("accepted a malformed device counter")
	}
}

func TestCounters(t *testing.T) {
	dir := t.TempDir()
	if _, err := snapshot(dir, portMetrics); err == nil {
		t.Fatal("empty directory")
	}
	if err := os.WriteFile(filepath.Join(dir, "retrans_pkts"), []byte("4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := snapshot(dir, portMetrics)
	if err != nil || s["retrans_pkts"] != 4 {
		t.Fatal(s, err)
	}
	d, r := delta(map[string]uint64{"rx_bytes": 10, "rx_drops": 12}, map[string]uint64{"rx_bytes": 110, "rx_drops": 1, "send_wrs": 8}, portMetrics)
	if len(d) != 1 || d["rx_bytes"] != 100 || len(r) != 1 || r[0] != "rx_drops" {
		t.Fatal(d, r)
	}
}

func TestDirections(t *testing.T) {
	root := t.TempDir()
	dir := testPort(t, root, "dev", "efa")
	// An unrelated malformed file must not be sampled.
	if err := os.WriteFile(filepath.Join(dir, "tx_pkts"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "rdma_read_resp_bytes")); err != nil {
		t.Fatal(err)
	}
	var cfg counterConfig
	f := flag.NewFlagSet("counters", flag.ContinueOnError)
	cfg.flags(f)
	if err := f.Parse([]string{"--directions", "--all-efa", "--sum", "--gb-per-sec", "--interval", "1ms", "--samples", "1"}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := sampleCounters(context.Background(), root, cfg, &out, false); err != nil {
		t.Fatal(err)
	}
	want := "tx=0.000GB/s rx=0.000GB/s send=0.000GB/s recv=0.000GB/s write=0.000GB/s write_rx=0.000GB/s read_rx=0.000GB/s rx_drops=+0 missing=rdma_read_resp_bytes"
	if !strings.Contains(out.String(), want) {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := sampleCounters(context.Background(), root, cfg, &out, true); err != nil {
		t.Fatal(err)
	}
	var r counterRow
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Delta) != 8 || len(r.GBPerSec) != 7 || !slices.Equal(r.Missing, []string{"rdma_read_resp_bytes"}) {
		t.Fatal(err, r)
	}
	if _, ok := r.Delta["rdma_write_recv_bytes"]; !ok {
		t.Fatal(r)
	}
	for _, args := range [][]string{{"--scope", "both"}, {"--scope", "device"}, {"--fields", "tx_bytes"}} {
		err := Counters(context.Background(), append([]string{"--directions", "--all-efa"}, args...), &out, &out)
		if err == nil || !strings.Contains(err.Error(), "--directions") {
			t.Fatal(args, err)
		}
	}
}
