// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type probeCoverage struct {
	Expected int      `json:"expected"`
	Matched  int      `json:"matched"`
	Missing  []string `json:"missing"`
}

type doctorReport struct {
	Schema            string                    `json:"schema"`
	KernelBTF         bool                      `json:"kernel_btf"`
	EFAModule         bool                      `json:"efa_module"`
	RDMASysfs         bool                      `json:"rdma_sysfs"`
	EFADevices        *int                      `json:"efa_devices"`
	DeviceCounterDirs int                       `json:"device_counter_dirs"`
	PortCounterDirs   int                       `json:"port_counter_dirs"`
	DriverSymbols     map[string]bool           `json:"driver_symbols"`
	ProviderState     string                    `json:"provider_state"`
	MatchedProbes     int                       `json:"matched_probes"`
	Families          map[string]*probeCoverage `json:"families,omitempty"`
	ExpectFabric      string                    `json:"expect_fabric,omitempty"`
}

func driverSymbols() map[string]bool {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return nil
	}
	defer f.Close()
	found := make(map[string]bool)
	for _, p := range driverProbes {
		found[p.name] = false
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, " efa_") {
			continue
		}
		if fields := strings.Fields(line); len(fields) >= 3 {
			if _, known := found[fields[2]]; known {
				found[fields[2]] = true
			}
		}
	}
	if scanner.Err() != nil {
		return nil
	}
	return found
}

func probeFamily(name string) string {
	switch {
	case strings.HasPrefix(name, "efa_rdm_"):
		return "rdm"
	case strings.HasPrefix(name, "efa_proto_"):
		return "proto"
	case strings.HasPrefix(name, "efa_mr_cache_"):
		return "cache"
	default:
		return "base"
	}
}

// Count each name once. Different addresses for a single name cannot fill
// gaps in another operation or another generation of the provider.
func symbolCoverage(ps []probe) map[string]*probeCoverage {
	seen := make(map[string]bool)
	for _, p := range ps {
		seen[p.name] = true
	}
	families := make(map[string]*probeCoverage)
	for name := range providerProbes() {
		key := probeFamily(name)
		if families[key] == nil {
			families[key] = &probeCoverage{Missing: []string{}}
		}
		c := families[key]
		c.Expected++
		if seen[name] {
			c.Matched++
		} else {
			c.Missing = append(c.Missing, name)
		}
	}
	for _, c := range families {
		sort.Strings(c.Missing)
	}
	return families
}

func (r doctorReport) referenceFamilies() []string {
	switch r.ExpectFabric {
	case "efa":
		return []string{"rdm", "proto"}
	case "efa-direct":
		return []string{"base"}
	}
	return nil
}

func (r doctorReport) checkFabric() error {
	if r.ExpectFabric == "" {
		return nil
	}
	for _, family := range r.referenceFamilies() {
		c := r.Families[family]
		if c != nil && c.Expected > 0 && c.Expected == c.Matched {
			return nil
		}
	}
	return fmt.Errorf("incomplete %s reference symbols, check the selected image and matching --symbols or try a separate hook run", r.ExpectFabric)
}

func (r *doctorReport) inspectDevices(root string, text io.Writer) {
	names, err := efaDevices(root)
	if err != nil && !errors.Is(err, errNoEFA) {
		fmt.Fprintln(text, "EFA device inventory unavailable")
		return
	}
	count := len(names)
	r.EFADevices = &count
	fmt.Fprintf(text, "EFA devices=%d\n", count)
	countDir := func(dir string) int {
		path := filepath.Join(dir, "hw_counters")
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			fmt.Fprintln(text, "counter directory", path)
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
}

func doctor(t target, expect string, asJSON bool, out io.Writer) error {
	if expect != "" && expect != "efa" && expect != "efa-direct" {
		return errors.New("--expect-fabric must be efa or efa-direct")
	}
	if t.pid == 0 && t.lib == "" && (t.symbols != "" || expect != "") {
		return errors.New("--symbols and --expect-fabric require --lib or --pid")
	}
	if t.pid != 0 {
		if err := checkPID(t.pid); err != nil {
			return err
		}
	}
	r := doctorReport{Schema: "efadump/doctor/1", ProviderState: "not_requested", ExpectFabric: expect}
	// Keep paths, PID and lookup errors out of the machine-readable report.
	text := out
	if asJSON {
		text = io.Discard
	}
	visible := func(path string) bool {
		_, err := os.Stat(path)
		fmt.Fprintf(text, "%s present=%t\n", path, err == nil)
		return err == nil
	}
	r.KernelBTF = visible("/sys/kernel/btf/vmlinux")
	r.EFAModule = visible("/sys/module/efa")
	r.RDMASysfs = visible(rdmaRoot)
	r.inspectDevices(rdmaRoot, text)
	r.DriverSymbols = driverSymbols()
	if r.DriverSymbols == nil {
		fmt.Fprintln(text, "kernel symbol listing unavailable")
	} else {
		for _, p := range driverProbes {
			fmt.Fprintf(text, "%s listed=%t\n", p.name, r.DriverSymbols[p.name])
		}
	}
	path := t.lib
	if t.pid != 0 {
		var err error
		path, err = mappedLibrary(t.pid, t.lib)
		if err != nil {
			fmt.Fprintln(text, "OFI:", err)
			if t.lib != "" || t.symbols != "" {
				return err
			}
			r.ProviderState = "unresolved"
		}
	}
	if path != "" {
		ps, err := probeList(path, t.symbols)
		if err != nil {
			return err
		}
		r.ProviderState = "inspected"
		r.MatchedProbes = len(ps)
		r.Families = symbolCoverage(ps)
		fmt.Fprintf(text, "OFI image=%q matched_probes=%d\n", path, len(ps))
		reportMRProbes(text, ps)
		if len(ps) == 0 {
			fmt.Fprintln(text, "No supported function symbols. Use matching --symbols debuginfo or the hook command.")
		}
		for _, p := range ps {
			fmt.Fprintln(text, " ", p.name)
		}
		for _, key := range r.referenceFamilies() {
			c := r.Families[key]
			fmt.Fprintf(text, "reference=%s matched=%d/%d missing=%s\n", key, c.Matched, c.Expected, strings.Join(c.Missing, ","))
		}
	}
	if asJSON {
		if err := json.NewEncoder(out).Encode(r); err != nil {
			return err
		}
	}
	return r.checkFabric()
}
