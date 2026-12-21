// SPDX-License-Identifier: BSD-2-Clause
package host

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
)

// Use PCI identifiers throughout. CUDA ordinals need not agree between
// containers, and a single PCI function can back several GPU partitions.
var pciID = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]$`)
var pciRoot = regexp.MustCompile(`^pci[0-9a-f]{4}:[0-9a-f]{2}$`)

// NormalizePCI accepts PCI addresses from sysfs or nvidia-smi.
func NormalizePCI(s string) (string, error) {
	s = strings.ToLower(s)
	// nvidia-smi can print the domain as eight hex digits.
	if len(s) == 16 && strings.HasPrefix(s, "0000") {
		s = s[4:]
	}
	if !pciID.MatchString(s) {
		return "", errors.New("expected a PCI ID such as 0000:1a:00.0")
	}
	return s, nil
}

type pciEndpoint struct {
	Device  string   `json:"device,omitempty"`
	PCI     string   `json:"pci"`
	NUMA    *int     `json:"numa"`
	Root    string   `json:"pcie_root"`
	Bridges []string `json:"bridges"`
}

type topologyPair struct {
	GPU          string `json:"gpu_pci"`
	Device       string `json:"device"`
	NUMA         string `json:"numa"`
	PCIe         string `json:"pcie"`
	CommonBridge string `json:"common_bridge,omitempty"`
}

type topologyReport struct {
	Schema    string         `json:"schema"`
	Synthetic bool           `json:"synthetic"`
	GPUs      []pciEndpoint  `json:"gpus"`
	EFAs      []pciEndpoint  `json:"efas"`
	Pairs     []topologyPair `json:"pairs"`
}

func numaNode(value string) *int {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 32)
	if err != nil || n < 0 {
		return nil
	}
	node := int(n)
	return &node
}

// Only expose validated PCI path components. A flattened or incomplete
// sysfs view can still provide the NUMA node independently of the root.
func endpoint(device, path, node string) pciEndpoint {
	e := pciEndpoint{Device: device, PCI: "unknown", NUMA: numaNode(node), Root: "unknown"}
	id := filepath.Base(path)
	if !pciID.MatchString(id) {
		return e
	}
	e.PCI = id
	parts := strings.Split(filepath.Clean(path), string(filepath.Separator))
	last := len(parts) - 1
	start := last
	for start > 0 && pciID.MatchString(parts[start-1]) && parts[start-1][:4] == id[:4] {
		start--
	}
	if start > 0 && pciRoot.MatchString(parts[start-1]) && parts[start-1] == "pci"+parts[start][:7] {
		e.Root = parts[start-1]
		e.Bridges = parts[start:last]
	}
	return e
}

func readEndpoint(device, dir string) (pciEndpoint, error) {
	path, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return pciEndpoint{}, err
	}
	data, _ := os.ReadFile(filepath.Join(path, "numa_node"))
	return endpoint(device, path, string(data)), nil
}

func hostTopology(root string) ([]pciEndpoint, []pciEndpoint, error) {
	gpuDir := filepath.Join(root, "bus/pci/drivers/nvidia")
	entries, err := os.ReadDir(gpuDir)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot enumerate NVIDIA PCI devices: %w", err)
	}
	var gpus, efas []pciEndpoint
	for _, entry := range entries {
		if !pciID.MatchString(entry.Name()) {
			continue
		}
		dir := filepath.Join(gpuDir, entry.Name())
		// The NVIDIA driver also binds non-display functions such as switches.
		class, err := os.ReadFile(filepath.Join(dir, "class"))
		if err != nil {
			return nil, nil, err
		}
		code, err := strconv.ParseUint(strings.TrimSpace(string(class)), 0, 24)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid PCI class for %s", entry.Name())
		}
		if code>>16 != 0x03 {
			continue
		}
		gpu, err := readEndpoint("", dir)
		if err != nil {
			return nil, nil, err
		}
		if gpu.PCI != entry.Name() {
			return nil, nil, errors.New("cannot verify NVIDIA PCI device link")
		}
		gpus = append(gpus, gpu)
	}
	if len(gpus) == 0 {
		return nil, nil, errors.New("no visible NVIDIA display or 3D controllers bound to nvidia")
	}
	rdma := filepath.Join(root, "class/infiniband")
	names, err := efaDevices(rdma)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot enumerate EFA devices: %w", err)
	}
	for _, name := range names {
		efa, err := readEndpoint(name, filepath.Join(rdma, name, "device"))
		if err != nil {
			return nil, nil, err
		}
		efas = append(efas, efa)
	}
	return gpus, efas, nil
}

func demoTopology() ([]pciEndpoint, []pciEndpoint) {
	gpus := []pciEndpoint{
		endpoint("", "pci0000:00/0000:00:01.0/0000:1a:00.0", "0"),
		endpoint("", "pci0000:80/0000:80:01.0/0000:81:00.0", "1"),
	}
	efas := []pciEndpoint{
		endpoint("efa0", "pci0000:00/0000:00:01.0/0000:1a:01.0", "0"),
		endpoint("efa1", "pci0000:00/0000:00:02.0/0000:2b:00.0", "0"),
		endpoint("efa2", "pci0000:80/0000:80:01.0/0000:81:01.0", "-1"),
	}
	return gpus, efas
}

func compareEndpoints(gpu, efa pciEndpoint) topologyPair {
	p := topologyPair{GPU: gpu.PCI, Device: efa.Device, NUMA: "unknown", PCIe: "unknown"}
	if gpu.NUMA != nil && efa.NUMA != nil {
		p.NUMA = "different"
		if *gpu.NUMA == *efa.NUMA {
			p.NUMA = "same"
		}
	}
	if gpu.Root == "unknown" || efa.Root == "unknown" {
		return p
	}
	if gpu.Root != efa.Root {
		p.PCIe = "different_roots"
		return p
	}
	p.PCIe = "shared_root"
	for i, bridge := range gpu.Bridges {
		if i >= len(efa.Bridges) || efa.Bridges[i] != bridge {
			break
		}
		p.PCIe, p.CommonBridge = "shared_bridge", bridge
	}
	return p
}

func nodeLabel(node *int) string {
	if node == nil {
		return "unknown"
	}
	return strconv.Itoa(*node)
}

func (r topologyReport) print(out io.Writer) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if r.Synthetic {
		fmt.Fprintln(w, "DEMO (synthetic)")
	}
	fmt.Fprintln(w, "GPU_PCI\tGPU_NODE\tEFA\tEFA_PCI\tEFA_NODE\tNUMA\tPCIE\tCOMMON")
	for i, gpu := range r.GPUs {
		for j, efa := range r.EFAs {
			pair := r.Pairs[i*len(r.EFAs)+j]
			common := pair.CommonBridge
			if common == "" {
				common = "-"
				if pair.PCIe == "shared_root" {
					common = gpu.Root
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", gpu.PCI, nodeLabel(gpu.NUMA),
				efa.Device, efa.PCI, nodeLabel(efa.NUMA), pair.NUMA, pair.PCIe, common)
		}
	}
	return w.Flush()
}

type nearestGPU struct {
	GPU     string   `json:"gpu_pci"`
	Basis   string   `json:"basis"`
	Devices []string `json:"devices"`
}

// Prefer the shortest visible path through a common PCIe bridge, then
// a shared root, then a known NUMA match. Keep ties and unknowns explicit.
func nearest(gpu pciEndpoint, efas []pciEndpoint) nearestGPU {
	row := nearestGPU{GPU: gpu.PCI, Basis: "unknown", Devices: []string{}}
	best, distance := 0, 0
	for _, e := range efas {
		p := compareEndpoints(gpu, e)
		rank, hops, basis := 0, 0, p.PCIe
		switch {
		case p.PCIe == "shared_bridge":
			rank = 3
			for i, b := range gpu.Bridges {
				if b == p.CommonBridge {
					hops = len(gpu.Bridges) + len(e.Bridges) - 2*(i+1)
					break
				}
			}
		case p.PCIe == "shared_root":
			rank = 2
			hops = len(gpu.Bridges) + len(e.Bridges)
		case p.NUMA == "same":
			rank, basis = 1, "same_numa"
		default:
			continue
		}
		if rank > best || rank == best && hops < distance {
			row.Devices = row.Devices[:0]
			row.Basis, best, distance = basis, rank, hops
		}
		if rank == best && distance == hops {
			row.Devices = append(row.Devices, e.Device)
		}
	}
	return row
}

func (r topologyReport) summary(out io.Writer, asJSON bool) error {
	var rows []nearestGPU
	for _, gpu := range r.GPUs {
		rows = append(rows, nearest(gpu, r.EFAs))
	}
	if asJSON {
		return json.NewEncoder(out).Encode(struct {
			Schema    string       `json:"schema"`
			Synthetic bool         `json:"synthetic"`
			GPUs      []nearestGPU `json:"gpus"`
		}{"efadump/topology-summary/1", r.Synthetic, rows})
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if r.Synthetic {
		fmt.Fprintln(w, "DEMO (synthetic)")
	}
	fmt.Fprintln(w, "GPU_PCI\tBASIS\tNEAREST_EFAS")
	for _, row := range rows {
		names := strings.Join(row.Devices, ",")
		if names == "" {
			names = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", row.GPU, row.Basis, names)
	}
	return w.Flush()
}

// Topology compares GPU and EFA paths under a sysfs root.
func Topology(args []string, root string, out, log io.Writer) error {
	fs := flag.NewFlagSet("topology", flag.ContinueOnError)
	fs.SetOutput(log)
	var gpu, device string
	fs.Func("gpu", "select one GPU by PCI ID", func(s string) error {
		if gpu != "" {
			return errors.New("specify --gpu once")
		}
		var err error
		gpu, err = NormalizePCI(s)
		return err
	})
	fs.Func("device", "select an EFA by RDMA name or PCI ID", func(s string) error {
		if device != "" {
			return errors.New("specify --device once")
		}
		if devName.MatchString(s) {
			device = s
			return nil
		}
		var err error
		device, err = NormalizePCI(s)
		return err
	})
	summary := fs.Bool("summary", false, "show the closest visible EFA paths per GPU, including ties")
	demo := fs.Bool("demo", false, "use a synthetic topology without reading sysfs")
	asJSON := fs.Bool("json", false, "print one JSON topology report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected topology arguments")
	}
	var gpus, efas []pciEndpoint
	if *demo {
		gpus, efas = demoTopology()
	} else {
		var err error
		gpus, efas, err = hostTopology(root)
		if err != nil {
			return err
		}
	}
	r := topologyReport{Schema: "efadump/topology/1", Synthetic: *demo}
	for _, g := range gpus {
		if gpu == "" || gpu == g.PCI {
			r.GPUs = append(r.GPUs, g)
		}
	}
	for _, e := range efas {
		if device == "" || device == e.Device || (e.PCI != "unknown" && device == e.PCI) {
			r.EFAs = append(r.EFAs, e)
		}
	}
	if len(r.GPUs) == 0 || len(r.EFAs) == 0 {
		return errors.New("no visible GPU and EFA pair matches the selection")
	}
	if *summary {
		return r.summary(out, *asJSON)
	}
	for _, g := range r.GPUs {
		for _, e := range r.EFAs {
			r.Pairs = append(r.Pairs, compareEndpoints(g, e))
		}
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(r)
	}
	return r.print(out)
}
