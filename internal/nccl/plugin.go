// SPDX-License-Identifier: BSD-2-Clause
package nccl

import (
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type pluginReport struct {
	Schema       string `json:"schema"`
	ABIs         []int  `json:"net_plugin_abis"`
	SocketForced bool   `json:"socket_forced"`
	Selector     string `json:"selector"`
	Lookup       string `json:"lookup"`
	Finding      string `json:"finding"`
	Check        string `json:"check"`
}

var pluginSymbol = regexp.MustCompile(`^ncclNetPlugin_v([1-9][0-9]{0,3})$`)

// NCCL looks up exported NET interface objects. Imports, CollNet symbols
// and functions with similar names cannot establish a NET interface.
func netABIs(f *os.File) ([]int, error) {
	obj, err := elf.NewFile(f)
	if err != nil || obj.Type != elf.ET_DYN {
		return nil, errors.New("expected a trusted NET plugin ELF shared library")
	}
	syms, err := obj.DynamicSymbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return nil, errors.New("cannot read NET plugin dynamic symbols")
	}
	versions := []int{}
	for _, s := range syms {
		bind, vis := elf.ST_BIND(s.Info), elf.ST_VISIBILITY(s.Other)
		if s.Section == elf.SHN_UNDEF || elf.ST_TYPE(s.Info) != elf.STT_OBJECT ||
			(bind != elf.STB_GLOBAL && bind != elf.STB_WEAK) || (vis != elf.STV_DEFAULT && vis != elf.STV_PROTECTED) {
			continue
		}
		if m := pluginSymbol.FindStringSubmatch(s.Name); m != nil {
			version, _ := strconv.Atoi(m[1])
			versions = append(versions, version)
		}
	}
	slices.Sort(versions)
	return slices.Compact(versions), nil
}

// Compare file identities, including symlink aliases. Never open a library
// named by the environment. Search only literal absolute directory entries.
// The loader cache, RPATH, RUNPATH and dependency resolution are outside scope.
func pluginLookup(file os.FileInfo, selector, paths string) (string, string) {
	match := func(path string) string {
		candidate, err := os.Stat(path)
		if os.IsNotExist(err) {
			return ""
		}
		if err != nil || !candidate.Mode().IsRegular() {
			return "unverified"
		}
		if os.SameFile(file, candidate) {
			return "matched"
		}
		return "different_file"
	}
	mode := "default"
	names := []string{"libnccl-net.so"}
	switch {
	case strings.EqualFold(selector, "none"):
		return "disabled", "unverified"
	case strings.ContainsAny(selector, ",$") || strings.HasPrefix(selector, "."):
		return "custom", "unverified"
	case filepath.IsAbs(selector):
		if found := match(selector); found != "" {
			return "absolute", found
		}
		return "absolute", "unverified"
	case strings.Contains(selector, "/"):
		return "custom", "unverified"
	case selector != "":
		mode = "named"
		names = []string{selector}
		if !strings.HasPrefix(selector, "lib") || !strings.HasSuffix(selector, ".so") {
			names = append(names, "libnccl-net-"+selector+".so")
		}
	}
	dirs := strings.Split(strings.ReplaceAll(paths, ";", ":"), ":")
	for _, name := range names {
		for _, dir := range dirs {
			if !filepath.IsAbs(dir) || strings.Contains(dir, "$") {
				return mode, "unverified"
			}
			// Preserve ".." after a symlink for the kernel to resolve.
			if found := match(dir + "/" + name); found != "" {
				return mode, found
			}
		}
	}
	return mode, "unverified"
}

// CheckPlugin inspects a trusted NET plugin without loading its code.
func CheckPlugin(path string, asJSON bool, out io.Writer) error {
	// Inspect a single trusted artifact in the caller's mount namespace.
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("expected a regular NET plugin file in the workload image")
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot read the NET plugin file")
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return errors.New("NET plugin file changed during inspection")
	}
	abis, err := netABIs(f)
	if err != nil {
		return err
	}
	r := pluginReport{Schema: "efadump/nccl-plugin/1", ABIs: abis, SocketForced: strings.EqualFold(os.Getenv("NCCL_NET"), "socket")}
	r.Selector, r.Lookup = pluginLookup(info, os.Getenv("NCCL_NET_PLUGIN"), os.Getenv("LD_LIBRARY_PATH"))
	switch {
	case r.SocketForced:
		r.Finding, r.Check = "socket_forced", "Review NCCL_NET=Socket in the launcher before changing library paths."
	case r.Selector == "disabled":
		r.Finding, r.Check = "plugin_disabled", "Review NCCL_NET_PLUGIN=none and the NCCL version in this image."
	case len(abis) == 0:
		r.Finding, r.Check = "net_plugin_no_exports", "No exported ncclNetPlugin_vN interface found. Check the plugin file and build."
	case r.Lookup == "different_file":
		r.Finding, r.Check = "net_plugin_different_file", "The explicit path or first matching search entry points to a different file. Check mount precedence and plugin selection."
	case r.Lookup != "matched":
		r.Finding, r.Check = "net_plugin_unverified", "Check NCCL_NET_PLUGIN, the plugin filename, LD_LIBRARY_PATH and the loader cache inside the workload."
	default:
		r.Finding, r.Check = "net_plugin_candidate", "The file matches a search candidate. Verify ABI compatibility, dependencies and final selection with efadump explain nccl."
	}
	if asJSON {
		return json.NewEncoder(out).Encode(r)
	}
	_, err = fmt.Fprintf(out, "net_plugin_abis=%v socket_forced=%t selector=%s lookup=%s\n  %s  %s\n", r.ABIs, r.SocketForced, r.Selector, r.Lookup, r.Finding, r.Check)
	return err
}
