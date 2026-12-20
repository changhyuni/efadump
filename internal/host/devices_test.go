// SPDX-License-Identifier: BSD-2-Clause
package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDevicesDemo(t *testing.T) {
	out := runDevices(t, "--demo", "--json")
	var r deviceReport
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Schema != "efadump/devices/1" || !r.Synthetic ||
		len(r.EFAs) != 3 || r.EFAs[0].PCI != "0000:1a:01.0" || r.EFAs[2].Counters != nil {
		t.Fatal(err, out)
	}
	table := runDevices(t, "--demo")
	if !strings.HasPrefix(table, "DEMO (synthetic)\n") || strings.Count(table, "\n") != 5 ||
		!strings.Contains(table, "PORT_COUNTERS") || !strings.Contains(table, "unknown") {
		t.Fatal(table)
	}
	for _, args := range [][]string{{"--demo", "extra"}, {"--all-efa"}, {"--pid", "1"}} {
		var buf bytes.Buffer
		if err := Devices(args, "", &buf, io.Discard); err == nil || buf.Len() != 0 {
			t.Fatal(args, err, buf.String())
		}
	}
}

func TestDevicesMixedDrivers(t *testing.T) {
	root := t.TempDir()
	fixturePCI(t, root, "pci0000:00/0000:00:01.0", "0x020000", "efa", "rdmap0s1", "0")
	fixturePCI(t, root, "pci0000:00/0000:00:02.0", "0x020000", "mlx5_core", "efa0", "1")
	fixturePCI(t, root, "pci0000:00/0000:00:03.0", "0x020000", "efa", "hidden", "1")
	root = filepath.Join(root, "class/infiniband")
	if err := os.Remove(filepath.Join(root, "hidden/device/driver")); err != nil {
		t.Fatal(err)
	}
	write := func(rel, data string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"rdmap0s1", "efa0", "hidden"} {
		// Inventory uses file names only, even with invalid counter values.
		write(name+"/hw_counters/reg_mr_err", "private")
		write(name+"/hw_counters/tx_bytes", "private")
		write(name+"/ports/1/hw_counters/tx_bytes", "private")
		write(name+"/ports/1/hw_counters/rx_bytes", "private")
		write(name+"/ports/1/hw_counters/lifespan", "private")
		write(name+"/ports/1/state", "4: ACTIVE\n")
	}
	write("rdmap0s1/ports/10/state", "1: DOWN\n")
	write("rdmap0s1/ports/2/state", "4: private\n")
	write("rdmap0s1/ports/2/hw_counters/private", "private")
	for _, name := range []string{"0", "01", "ghost", "4294967296"} {
		write("rdmap0s1/ports/"+name+"/hw_counters/rx_bytes", "private")
	}
	var buf bytes.Buffer
	if err := Devices([]string{"--json"}, root, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	var r deviceReport
	if err := json.Unmarshal(buf.Bytes(), &r); err != nil || r.Synthetic || len(r.EFAs) != 1 ||
		strings.Contains(buf.String(), root) || strings.Contains(buf.String(), "private") {
		t.Fatal(err, buf.String())
	}
	d := r.EFAs[0]
	if d.Device != "rdmap0s1" || d.PCI != "0000:00:01.0" || d.NUMA == nil || *d.NUMA != 0 ||
		!slices.Equal(d.Counters, []string{"reg_mr_err"}) || len(d.Ports) != 3 {
		t.Fatal(d)
	}
	p := d.Ports
	if p[0].Port != 1 || p[0].State != "ACTIVE" || !slices.Equal(p[0].Counters, []string{"rx_bytes", "tx_bytes"}) ||
		p[1].Port != 2 || p[1].State != "unknown" || p[1].Counters == nil || len(p[1].Counters) != 0 ||
		p[2].Port != 10 || p[2].State != "DOWN" || p[2].Counters != nil {
		t.Fatal(p)
	}
	buf.Reset()
	var report Inventory
	report.Inspect(root, &buf)
	if report.EFADevices == nil || *report.EFADevices != 1 || report.DeviceCounterDirs != 1 || report.PortCounterDirs != 2 ||
		strings.Contains(buf.String(), "efa0") || strings.Contains(buf.String(), "hidden") {
		t.Fatal(report, buf.String())
	}
}

func TestDevicesLimitedVisibility(t *testing.T) {
	root := t.TempDir()
	var out bytes.Buffer
	var unavailable, empty Inventory
	unavailable.Inspect(filepath.Join(root, "missing"), io.Discard)
	testPort(t, root, "efa0", "other")
	empty.Inspect(root, io.Discard)
	if unavailable.EFADevices != nil || empty.EFADevices == nil || *empty.EFADevices != 0 {
		t.Fatal(unavailable, empty)
	}
	if err := Devices([]string{"--json"}, root, &out, io.Discard); !errors.Is(err, errNoEFA) || out.Len() > 0 {
		t.Fatal(err, out.String())
	}
	testPort(t, root, "dev", "efa")
	if err := os.RemoveAll(filepath.Join(root, "dev/ports")); err != nil {
		t.Fatal(err)
	}
	if err := Devices(nil, root, &out, io.Discard); err != nil || !strings.Contains(out.String(), "dev") ||
		!strings.Contains(out.String(), "unknown") || strings.Contains(out.String(), "efa0") {
		t.Fatal(err, out.String())
	}
	ds, err := hostDevices(root)
	if err != nil || len(ds) != 1 || ds[0].Ports != nil || ds[0].NUMA != nil || ds[0].PCI != "unknown" {
		t.Fatal(ds, err)
	}
}

func TestCountersRejectUnverifiedDevices(t *testing.T) {
	root := t.TempDir()
	testPort(t, root, "valid", "efa")
	testPort(t, root, "efa0", "other")
	testPort(t, root, "hidden", "efa")
	if err := os.Remove(filepath.Join(root, "hidden/device/driver")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"efa0", "hidden", "absent"} {
		for _, scope := range []string{"port", "device", "both"} {
			var dst bytes.Buffer
			cfg := counterConfig{devices: []string{"valid", name}, scope: scope, port: 1, samples: 1, interval: time.Millisecond}
			err := sampleCounters(context.Background(), root, cfg, &dst, true)
			if err == nil || !strings.Contains(err.Error(), name+": cannot verify EFA") || dst.Len() != 0 {
				t.Fatal(name, scope, err, dst.String())
			}
		}
	}
}

type counterWriter func([]byte) (int, error)

func (write counterWriter) Write(p []byte) (int, error) { return write(p) }

func TestCountersRecheckDriverBetweenSweeps(t *testing.T) {
	root := t.TempDir()
	testPort(t, root, "rdma0", "efa")
	link := filepath.Join(root, "rdma0/device/driver")
	seen := 0
	dst := counterWriter(func(p []byte) (int, error) {
		seen++
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../drivers/other", link); err != nil {
			t.Fatal(err)
		}
		return len(p), nil
	})
	cfg := counterConfig{allEFA: true, scope: "port", port: 1, samples: 2, interval: time.Millisecond}
	if err := sampleCounters(context.Background(), root, cfg, dst, true); err == nil ||
		!strings.Contains(err.Error(), "cannot verify EFA") || seen != 1 {
		t.Fatal(err, seen)
	}
}

func runDevices(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := Devices(args, "", &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	return out.String()
}
