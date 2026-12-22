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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
)

// RDMARoot is the Linux RDMA class directory.
const RDMARoot = "/sys/class/infiniband"

var devName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
var errNoEFA = errors.New("no visible devices bound to the EFA driver, check the worker's sysfs view")

// PID 1 may be a container init. Equality alone cannot prove host visibility.
func counterHint() string {
	msg := "Check the worker's RDMA sysfs view and permissions. In Kubernetes verify hostNetwork for the diagnostic Pod."
	self, e1 := os.Stat("/proc/self/ns/net")
	init, e2 := os.Stat("/proc/1/ns/net")
	if e1 == nil && e2 == nil && !os.SameFile(self, init) {
		return "The network namespace differs from PID 1. " + msg
	}
	return msg
}

// RDMA names can change. Only the driver link establishes an EFA binding.
func efaBound(root, name string) (bool, error) {
	if !devName.MatchString(name) {
		return false, nil
	}
	driver, err := os.Readlink(filepath.Join(root, name, "device", "driver"))
	if os.IsNotExist(err) || os.IsPermission(err) || errors.Is(err, syscall.EINVAL) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return filepath.Base(driver) == "efa", nil
}

func efaDevices(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("cannot enumerate RDMA devices: %w. %s", err, counterHint())
	}
	var names []string
	for _, entry := range entries {
		ok, err := efaBound(root, entry.Name())
		if err != nil {
			return nil, err
		}
		if ok {
			names = append(names, entry.Name())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%w. %s", errNoEFA, counterHint())
	}
	slices.SortFunc(names, naturalName)
	return names, nil
}

// Compare decimal runs by magnitude without overflowing an integer.
func naturalName(a, b string) int {
	origA, origB := a, b
	digits := func(s string) int {
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i
	}
	for len(a) > 0 && len(b) > 0 {
		i, j := digits(a), digits(b)
		if i > 0 && j > 0 {
			x, y := strings.TrimLeft(a[:i], "0"), strings.TrimLeft(b[:j], "0")
			if len(x) != len(y) {
				return len(x) - len(y)
			}
			if x != y {
				return strings.Compare(x, y)
			}
			a, b = a[i:], b[j:]
		} else {
			if a[0] != b[0] {
				return int(a[0]) - int(b[0])
			}
			a, b = a[1:], b[1:]
		}
	}
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(origA, origB)
}

type efaPort struct {
	Port     int      `json:"port"`
	State    string   `json:"state"`
	Counters []string `json:"port_counters"`
}

type efaDevice struct {
	Device   string    `json:"device"`
	PCI      string    `json:"pci"`
	NUMA     *int      `json:"numa"`
	Counters []string  `json:"device_counters"`
	Ports    []efaPort `json:"ports"`
}

type deviceReport struct {
	Schema    string      `json:"schema"`
	Synthetic bool        `json:"synthetic"`
	EFAs      []efaDevice `json:"efas"`
}

func portNumbers(dir string) []int {
	entries, err := os.ReadDir(filepath.Join(dir, "ports"))
	if err != nil {
		return nil
	}
	numbers := []int{}
	for _, entry := range entries {
		n, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err == nil && n > 0 && entry.IsDir() && strconv.FormatUint(n, 10) == entry.Name() {
			numbers = append(numbers, int(n))
		}
	}
	slices.Sort(numbers)
	return numbers
}

// Read directory entries only. Listing devices must never sample counters.
func visibleCounters(dir string, names []string) []string {
	entries, err := os.ReadDir(filepath.Join(dir, "hw_counters"))
	if err != nil {
		return nil
	}
	visible := []string{}
	for _, entry := range entries {
		if entry.Type().IsRegular() && slices.Contains(names, entry.Name()) {
			visible = append(visible, entry.Name())
		}
	}
	return visible
}

// Linux reports a numeric port state and a label. Never echo arbitrary text.
func portState(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "state"))
	if err != nil {
		return "unknown"
	}
	value := strings.TrimSpace(string(data))
	for i, state := range []string{"DOWN", "INIT", "ARMED", "ACTIVE", "ACTIVE_DEFER"} {
		if value == strconv.Itoa(i+1)+": "+state {
			return state
		}
	}
	return "unknown"
}

func hostDevices(root string) ([]efaDevice, error) {
	names, err := efaDevices(root)
	if err != nil {
		return nil, err
	}
	var devices []efaDevice
	for _, name := range names {
		dir := filepath.Join(root, name)
		ep, err := readEndpoint(name, filepath.Join(dir, "device"))
		if err != nil {
			return nil, err
		}
		d := efaDevice{Device: name, PCI: ep.PCI, NUMA: ep.NUMA, Counters: visibleCounters(dir, deviceMetrics)}
		if ports := portNumbers(dir); ports != nil {
			d.Ports = make([]efaPort, 0, len(ports))
			for _, n := range ports {
				p := filepath.Join(dir, "ports", strconv.Itoa(n))
				d.Ports = append(d.Ports, efaPort{Port: n, State: portState(p), Counters: visibleCounters(p, portMetrics)})
			}
		}
		devices = append(devices, d)
	}
	return devices, nil
}

func demoDevices() []efaDevice {
	_, efas := demoTopology()
	var devices []efaDevice
	for _, e := range efas {
		d := efaDevice{
			Device: e.Device, PCI: e.PCI, NUMA: e.NUMA,
			Counters: []string{"cmds_err", "reg_mr_err"},
			Ports:    []efaPort{{Port: 1, State: "ACTIVE", Counters: []string{"rx_bytes", "rx_pkts", "tx_bytes", "tx_pkts"}}},
		}
		if e.Device == "efa2" {
			d.Counters = nil
			d.Ports[0].State = "unknown"
		}
		devices = append(devices, d)
	}
	return devices
}

func counterCount(names []string) string {
	if names == nil {
		return "unknown"
	}
	return strconv.Itoa(len(names))
}

func (r deviceReport) print(out io.Writer) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if r.Synthetic {
		fmt.Fprintln(w, "DEMO (synthetic)")
	}
	fmt.Fprintln(w, "EFA\tPCI\tNUMA\tPORT\tSTATE\tPORT_COUNTERS\tDEVICE_COUNTERS")
	for _, d := range r.EFAs {
		if len(d.Ports) == 0 {
			fmt.Fprintf(w, "%s\t%s\t%s\t-\tunknown\tunknown\t%s\n", d.Device, d.PCI, nodeLabel(d.NUMA), counterCount(d.Counters))
		}
		for _, p := range d.Ports {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", d.Device, d.PCI, nodeLabel(d.NUMA), p.Port,
				p.State, counterCount(p.Counters), counterCount(d.Counters))
		}
	}
	return w.Flush()
}

// Devices lists visible devices bound to the EFA driver.
func Devices(args []string, root string, out, log io.Writer) error {
	fs := flag.NewFlagSet("devices", flag.ContinueOnError)
	fs.SetOutput(log)
	demo := fs.Bool("demo", false, "use a synthetic EFA inventory without reading sysfs")
	asJSON := fs.Bool("json", false, "print one JSON device report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected devices arguments")
	}
	r := deviceReport{Schema: "efadump/devices/1", Synthetic: *demo}
	if *demo {
		r.EFAs = demoDevices()
	} else {
		var err error
		r.EFAs, err = hostDevices(root)
		if err != nil {
			return err
		}
	}
	if !*demo {
		for _, d := range r.EFAs {
			if len(d.Ports) == 0 || slices.ContainsFunc(d.Ports, func(p efaPort) bool { return len(p.Counters) == 0 }) {
				fmt.Fprintln(log, "EFA port counters unavailable for one or more devices.", counterHint())
				break
			}
		}
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(r)
	}
	return r.print(out)
}

// Inventory records the visible EFA devices and hardware counter directories.
type Inventory struct {
	EFADevices        *int `json:"efa_devices"`
	DeviceCounterDirs int  `json:"device_counter_dirs"`
	PortCounterDirs   int  `json:"port_counter_dirs"`
}

// Inspect reports counter coverage once for the whole host.
func (r *Inventory) Inspect(root string, text io.Writer) {
	names, err := efaDevices(root)
	if err != nil && !errors.Is(err, errNoEFA) {
		fmt.Fprintln(text, "EFA device inventory unavailable")
		return
	}
	count := len(names)
	r.EFADevices = &count
	r.DeviceCounterDirs, r.PortCounterDirs = 0, 0
	countDir := func(dir string) int {
		path := filepath.Join(dir, "hw_counters")
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			return 1
		}
		return 0
	}
	for _, name := range names {
		dir := filepath.Join(root, name)
		r.DeviceCounterDirs += countDir(dir)
		for _, n := range portNumbers(dir) {
			r.PortCounterDirs += countDir(filepath.Join(dir, "ports", strconv.Itoa(n)))
		}
	}
	fmt.Fprintf(text, "EFA devices=%d device_counter_dirs=%d port_counter_dirs=%d\n", count, r.DeviceCounterDirs, r.PortCounterDirs)
}
