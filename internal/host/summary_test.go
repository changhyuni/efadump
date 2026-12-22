// SPDX-License-Identifier: BSD-2-Clause
package host

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCounterScopeAndRates(t *testing.T) {
	v := counterView{sum: true, rate: true, nonzero: true}
	if err := v.selectFields("tx_bytes,rx_drops,reg_mr_err"); err != nil || v.validate("both") != nil || v.validate("port") == nil {
		t.Fatal(err)
	}
	rows := []counterRow{
		{Device: "a", Scope: "port", Port: 1, WindowNS: 1e9, Delta: map[string]uint64{"tx_bytes": 15_460_000_000, "rx_drops": 0, "send_bytes": 10}},
		{Device: "a", Scope: "device", WindowNS: 1e9, Delta: map[string]uint64{"reg_mr_err": 3}},
		{Device: "b", Scope: "port", Port: 1, WindowNS: 2e9, Delta: map[string]uint64{"tx_bytes": 30_920_000_000, "rx_drops": 0}, MayBeCached: true},
		{Device: "b", Scope: "device", WindowNS: 2e9, Delta: map[string]uint64{"reg_mr_err": 4}},
	}
	got, err := v.present(rows)
	if err != nil || len(got) != 2 || got[0].Devices != 2 || got[0].GBPerSec["tx_bytes"] != 30.92 || got[0].Delta["tx_bytes"] != 46_380_000_000 || len(got[0].Delta) != 1 || got[1].Delta["reg_mr_err"] != 7 || !got[0].MayBeCached || got[0].MinWindow != 1e9 || got[0].MaxWindow != 2e9 {
		t.Fatal(got, err)
	}
	var out bytes.Buffer
	if err = got[0].write(&out, false); err != nil || !strings.Contains(out.String(), "tx_bytes=30.920GB/s") || !strings.Contains(out.String(), "may_be_cached=true") {
		t.Fatal(out.String(), err)
	}
	rows[2].Delta = nil
	rows[2].Reset = []string{"tx_bytes"}
	rows[2].Missing = []string{"rx_drops"}
	got, err = v.present(rows)
	if err != nil || len(got[0].Delta) != 0 || len(got[0].GBPerSec) != 0 || len(got[0].Reset) != 1 || len(got[0].Missing) != 1 {
		t.Fatal(got, err)
	}
	rows[2].Delta = map[string]uint64{"tx_bytes": math.MaxUint64}
	rows[2].Reset = nil
	if _, err := v.present(rows); err == nil {
		t.Fatal("accepted overflow")
	}
}

func TestCounterFieldSelectionAndVisibility(t *testing.T) {
	root := t.TempDir()
	dir := testPort(t, root, "dev", "efa")
	write := func(name, data string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("tx_bytes", "10")
	write("rx_bytes", "invalid")
	cfg := counterConfig{allEFA: true, scope: "both", samples: 1, port: 1, interval: time.Millisecond, counterView: counterView{fields: []string{"tx_bytes"}, sum: true}}
	var out bytes.Buffer
	err := sampleCounters(context.Background(), root, cfg, &out, true)
	var r counterRow
	if err != nil || json.Unmarshal(out.Bytes(), &r) != nil || r.Devices != 1 || len(r.Delta) != 1 || r.Scope != "port" {
		t.Fatal(err, out.String())
	}
	if err = os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err = sampleCounters(context.Background(), root, cfg, io.Discard, false); err == nil || !strings.Contains(err.Error(), "hostNetwork") {
		t.Fatal(err)
	}
	out.Reset()
	if err = Devices(nil, root, io.Discard, &out); err != nil || !strings.Contains(out.String(), "hostNetwork") {
		t.Fatal(err, out.String())
	}
}

func TestNearestGPU(t *testing.T) {
	g, e := demoTopology()
	tied := e[0]
	tied.Device = "efa3"
	r := nearest(g[0], append(e, tied))
	if r.Basis != "shared_bridge" || strings.Join(r.Devices, ",") != "efa0,efa3" {
		t.Fatal(r)
	}
	if r := nearest(pciEndpoint{Root: "unknown"}, e); len(r.Devices) != 0 || r.Basis != "unknown" {
		t.Fatal(r)
	}
	if text := runTopology(t, "--demo", "--summary"); strings.Count(text, "\n") != 4 || strings.Contains(text, "efa1") {
		t.Fatal(text)
	}
	if !strings.Contains(runTopology(t, "--demo", "--summary", "--json"), "efadump/topology-summary/1") {
		t.Fatal("summary schema")
	}
}

func TestQuietDeviceAndNumericOrder(t *testing.T) {
	s := counterView{nonzero: true}
	rows := []counterRow{
		{Device: "zero", Scope: "device", WindowNS: 1, Delta: map[string]uint64{"reg_mr_err": 0}},
		{Device: "reset", Scope: "device", WindowNS: 1, Reset: []string{"reg_mr_err"}},
		{Device: "busy", Scope: "device", WindowNS: 1, Delta: map[string]uint64{"reg_mr_err": 1}},
	}
	got, err := s.present(rows)
	if err != nil || len(got) != 2 || got[0].Device != "reset" || got[1].Device != "busy" {
		t.Fatal(got, err)
	}
	root := t.TempDir()
	for _, dev := range []string{"rdmap110s0", "rdmap85s11", "rdmap85s2"} {
		testPort(t, root, dev, "efa")
	}
	names, err := efaDevices(root)
	if err != nil || strings.Join(names, ",") != "rdmap85s2,rdmap85s11,rdmap110s0" {
		t.Fatal(names, err)
	}
	var inv Inventory
	var b bytes.Buffer
	inv.Inspect(root, &b)
	if strings.Count(b.String(), "\n") != 1 || !strings.Contains(b.String(), "port_counter_dirs=3") {
		t.Fatal(b.String())
	}
}
