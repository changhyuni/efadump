// SPDX-License-Identifier: BSD-2-Clause
package host

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTopologyDemo(t *testing.T) {
	table := runTopology(t, "--demo")
	if !strings.HasPrefix(table, "DEMO (synthetic)\n") || strings.Count(table, "\n") != 8 {
		t.Fatal(table)
	}
	for _, selector := range []string{"efa0", "0000:1a:01.0", "00000000:1A:01.0"} {
		out := runTopology(t, "--demo", "--json", "--gpu", "00000000:1A:00.0", "--device", selector)
		var r topologyReport
		if err := json.Unmarshal([]byte(out), &r); err != nil || r.Schema != "efadump/topology/1" || !r.Synthetic ||
			len(r.GPUs) != 1 || len(r.EFAs) != 1 || len(r.Pairs) != 1 ||
			r.Pairs[0] != (topologyPair{"0000:1a:00.0", "efa0", "same", "shared_bridge", "0000:00:01.0"}) {
			t.Fatal(out, err)
		}
	}
}

func TestTopologySelectors(t *testing.T) {
	for _, args := range [][]string{
		{"--gpu", "0"}, {"--gpu", ""}, {"--device", ""}, {"--gpu", "ffff0000:1a:00.0"},
		{"--gpu", "0000:1a:20.0"}, {"--gpu", "0000:1a:00.8"}, {"--gpu", "0000:ff:00.0"},
		{"--device", "../../efa0"}, {"--device", "efa7"}, {"--device", "efa0", "--device", "efa1"},
		{"--gpu", "0000:1a:00.0", "--gpu", "0000:81:00.0"}, {"--all-efa"}, {"extra"},
	} {
		var out bytes.Buffer
		err := Topology(append([]string{"--demo", "--json"}, args...), "", &out, io.Discard)
		if err == nil || out.Len() != 0 {
			t.Fatal(args, out.String())
		}
	}
}

func TestPCIPathEvidence(t *testing.T) {
	gpu := endpoint("", "/sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/0000:02:01.0/0000:03:00.0", "0\n")
	if gpu.Root != "pci0000:00" || !slices.Equal(gpu.Bridges, []string{"0000:00:01.0", "0000:01:00.0", "0000:02:01.0"}) {
		t.Fatal(gpu)
	}
	for _, c := range []struct {
		path, node, numa, pcie, common string
	}{
		{"pci0000:00/0000:00:01.0/0000:01:00.0/0000:02:02.0/0000:04:00.0", "0", "same", "shared_bridge", "0000:01:00.0"},
		{"pci0000:00/0000:00:03.0", "-1", "unknown", "shared_root", ""},
		{"pci0000:80/0000:80:00.0", "0", "same", "different_roots", ""},
		{"pci0001:00/0001:00:01.0", "1", "different", "different_roots", ""},
		{"pci0001:00/0000:00:01.0", "", "unknown", "unknown", ""},
		{"pci0000:00/0000:00:01.0/hidden/0000:02:01.0", "0", "same", "unknown", ""},
		{"flat/0000:11:00.0", "2", "different", "unknown", ""},
		{"unrelated", "invalid", "unknown", "unknown", ""},
	} {
		p := compareEndpoints(gpu, endpoint("dev", c.path, c.node))
		if p.NUMA != c.numa || p.PCIe != c.pcie || p.CommonBridge != c.common {
			t.Error(c, p)
		}
	}
}

// Build relative driver and RDMA class links like the ones under /sys.
func fixturePCI(t *testing.T, root, path, class, driver, rdma, node string) string {
	t.Helper()
	dir := filepath.Join(root, "devices", path)
	drv := filepath.Join(root, "bus/pci/drivers", driver)
	link := func(from, to string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(from), 0700); err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(filepath.Dir(from), to)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(rel, from); err != nil {
			t.Fatal(err)
		}
	}
	link(filepath.Join(drv, filepath.Base(dir)), dir)
	link(filepath.Join(dir, "driver"), drv)
	if rdma != "" {
		classDev := filepath.Join(dir, "infiniband", rdma)
		link(filepath.Join(root, "class/infiniband", rdma), classDev)
		link(filepath.Join(classDev, "device"), dir)
	}
	for key, val := range map[string]string{"class": class, "numa_node": node} {
		if val != "" {
			if err := os.WriteFile(filepath.Join(dir, key), []byte(val+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

func TestHostTopology(t *testing.T) {
	root := t.TempDir()
	fixturePCI(t, root, "pci0000:80/0000:80:00.0", "0x030200", "nvidia", "", "1")
	fixturePCI(t, root, "pci0000:00/0000:00:01.0", "0x030000", "nvidia", "", "0")
	fixturePCI(t, root, "pci0000:00/0000:00:02.0", "0x068000", "nvidia", "", "0")
	fixturePCI(t, root, "pci0000:00/0000:00:03.0", "0x030200", "vfio-pci", "", "0")
	fixturePCI(t, root, "pci0000:00/0000:00:04.0", "0x020000", "mlx5_core", "mlx5_0", "1")
	fixturePCI(t, root, "pci0000:80/0000:80:05.0", "0x020000", "efa", "rdma1", "")
	fixturePCI(t, root, "pci0000:00/0000:00:06.0", "0x020000", "efa", "rdma0", "0")
	var out bytes.Buffer
	if err := Topology([]string{"--json"}, root, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var r topologyReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Synthetic || len(r.GPUs) != 2 || len(r.EFAs) != 2 || len(r.Pairs) != 4 ||
		r.Pairs[0].Device != "rdma0" || r.Pairs[0].GPU != "0000:00:01.0" || r.Pairs[0].NUMA != "same" ||
		r.Pairs[3].PCIe != "shared_root" || r.Pairs[3].NUMA != "unknown" || r.EFAs[1].NUMA != nil ||
		strings.Contains(out.String(), root) || strings.Contains(out.String(), "mlx5") {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := Topology([]string{"--gpu", "00000000:80:00.0", "--device", "0000:00:06.0"}, root, &out, io.Discard); err != nil ||
		!strings.Contains(out.String(), "different_roots") || strings.Contains(out.String(), "rdma1") {
		t.Fatal(err, out.String())
	}
}

func TestMissingTopology(t *testing.T) {
	root := t.TempDir()
	checkFailure := func() {
		t.Helper()
		var out bytes.Buffer
		if err := Topology([]string{"--json"}, root, &out, io.Discard); err == nil || out.Len() != 0 {
			t.Fatal("incomplete inventory yielded a report", out.String())
		}
	}
	checkFailure()
	fixturePCI(t, root, "pci0000:00/0000:00:01.0", "0x030200", "nvidia", "", "0")
	checkFailure()
	fixturePCI(t, root, "pci0000:00/0000:00:02.0", "0x020000", "other", "efa0", "0")
	checkFailure()
	fixturePCI(t, root, "pci0000:00/0000:00:03.0", "0x020000", "efa", "efa1", "0")
	fixturePCI(t, root, "pci0000:00/0000:00:04.0", "broken", "nvidia", "", "0")
	checkFailure()
}

func TestTopologyMatrix(t *testing.T) {
	root := t.TempDir()
	for i := range 8 {
		bus := i * 16
		prefix := fmt.Sprintf("pci0000:%02x/0000:%02x:01.0/0000:%02x:", bus, bus, bus+1)
		node := fmt.Sprint(i / 2)
		fixturePCI(t, root, prefix+"00.0", "0x030200", "nvidia", "", node)
		for j := range 4 {
			fixturePCI(t, root, prefix+fmt.Sprintf("%02x.0", j+1), "0x020000", "efa",
				fmt.Sprintf("rdma%02d", i*4+j), node)
		}
	}
	read := func(args ...string) topologyReport {
		t.Helper()
		var out bytes.Buffer
		if err := Topology(append([]string{"--json"}, args...), root, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		var r topologyReport
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	full := read()
	sameNode, sharedBridge := 0, 0
	for _, p := range full.Pairs {
		if p.NUMA == "same" {
			sameNode++
		}
		if p.PCIe == "shared_bridge" {
			sharedBridge++
		}
	}
	if len(full.Pairs) != 256 || sameNode != 64 || sharedBridge != 32 {
		t.Fatal(len(full.Pairs), sameNode, sharedBridge)
	}
	single := read("--gpu", "00000000:71:00.0", "--device", "0000:71:04.0")
	if len(single.Pairs) != 1 || single.Pairs[0] != full.Pairs[255] || single.Pairs[0].Device != "rdma31" {
		t.Fatal(single)
	}
}

func runTopology(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := Topology(args, "", &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	return out.String()
}
