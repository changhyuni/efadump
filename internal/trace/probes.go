// SPDX-License-Identifier: BSD-2-Clause
package trace

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxTargets = 16

// path is opened in the tracer namespace. name is the verified mapping
// reported by the kernel, even when path is a pinned /proc/self/fd handle.
type providerImage struct {
	path, name string
	// Preserve the target mount namespace even after pinning path by fd.
	targetRoot string
}

// Target selects a fixed set of host processes and the requested probe layers.
type Target struct {
	BufferKiB            int
	VerboseVerifier      bool
	PID                  int
	Additional           []int
	Comm, Cgroup         string
	CgroupPrefix, PodUID string
	ofiOps               []string
	Wait                 bool
	WaitTimeout          time.Duration
	Expected             int
	start                string
	Lib, Symbols, Layer  string
}

// Flags registers the process and library selectors shared by trace and doctor.
func (t *Target) Flags(f *flag.FlagSet) {
	t.pidFlags(f)
	f.StringVar(&t.Lib, "lib", "", "mapped provider library")
	f.StringVar(&t.Symbols, "symbols", "", "matching provider debug file")
}

// TaskFlags registers command and workload selection for live probes.
func (t *Target) TaskFlags(f *flag.FlagSet) {
	f.StringVar(&t.Comm, "comm", "", "exact Linux task name")
	f.StringVar(&t.Cgroup, "cgroup", "", "exact unified cgroup path for --comm")
	f.StringVar(&t.CgroupPrefix, "cgroup-prefix", "", "unified cgroup subtree for --comm")
	f.StringVar(&t.PodUID, "pod-uid", "", "Kubernetes pod UID for --comm")
	f.IntVar(&t.Expected, "expect-pids", 1, "expected task count for --comm")
	f.BoolVar(&t.Wait, "wait", false, "wait for the requested task set")
	f.DurationVar(&t.WaitTimeout, "wait-timeout", 30*time.Second, "maximum task discovery time")
}

func (t *Target) pidFlags(f *flag.FlagSet) {
	f.Func("pid", "host PID (repeat for live capture), or one PID from the hook log", func(s string) error {
		pid, err := strconv.Atoi(s)
		if err != nil || pid < 1 || pid > 1<<31-1 {
			return errors.New("invalid PID")
		}
		if t.PID == 0 {
			t.PID = pid
			return nil
		}
		if pid == t.PID || slices.Contains(t.Additional, pid) {
			return errors.New("duplicate PID")
		}
		if len(t.Additional) >= maxTargets-1 {
			return errors.New("select at most 16 PIDs")
		}
		t.Additional = append(t.Additional, pid)
		return nil
	})
}

var podUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidateSelection runs before creating the destination capture.
func (t Target) ValidateSelection() error {
	if (t.PID != 0) == (t.Comm != "") {
		return errors.New("live capture requires --pid HOST_PID or --comm NAME")
	}
	groups := 0
	for _, path := range []string{t.Cgroup, t.CgroupPrefix} {
		if path == "" {
			continue
		}
		groups++
		if path == "/" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") {
			return errors.New("use an absolute non-root cgroup v2 path")
		}
	}
	if t.PodUID != "" {
		if !podUID.MatchString(t.PodUID) {
			return errors.New("--pod-uid requires a lowercase Kubernetes pod UUID")
		}
		groups++
	}
	if groups > 1 {
		return errors.New("choose one of --cgroup, --cgroup-prefix or --pod-uid")
	}
	if t.Comm == "" && (groups != 0 || t.Wait || t.Expected != 1) {
		return errors.New("group selectors, --wait and --expect-pids require --comm")
	}
	if len(t.Comm) > 15 || strings.ContainsAny(t.Comm, "/\x00\r\n") {
		return errors.New("--comm requires an exact task name of up to 15 bytes")
	}
	if t.Expected < 1 || t.Expected > maxTargets || (t.Expected > 1 && groups == 0) {
		return errors.New("use --expect-pids 1..16 and select --cgroup, --cgroup-prefix or --pod-uid for multiple matches")
	}
	if t.Wait && t.WaitTimeout <= 0 {
		return errors.New("--wait-timeout must be positive")
	}
	if max(t.Expected, 1+len(t.Additional))*t.BufferKiB > 262144 {
		return errors.New("combined ring buffers may not exceed 256 MiB")
	}
	return nil
}

// SelectOFI bounds the attach set before resolving symbols. Predicates here
// know only source and operation. The full expression still runs at delivery.
func (t *Target) SelectOFI(list string, possible func(Event) bool) error {
	supported := opNames[opMR:]
	var requested []string
	if list != "" {
		for _, part := range strings.Split(list, ",") {
			op := strings.ToUpper(strings.TrimSpace(part))
			if !slices.Contains(supported, op) || slices.Contains(requested, op) {
				return fmt.Errorf("use distinct --ofi-ops from %s", strings.ToLower(strings.Join(supported, ", ")))
			}
			requested = append(requested, op)
		}
	}
	t.ofiOps = nil
	for _, op := range supported {
		if len(requested) > 0 && !slices.Contains(requested, op) {
			continue
		}
		if possible == nil || possible(Event{Source: "ofi", Op: op}) {
			t.ofiOps = append(t.ofiOps, op)
		}
	}
	if len(t.ofiOps) > 0 {
		return nil
	}
	if t.Layer == "both" && possible != nil {
		for _, op := range opNames[opReg:opMR] {
			if possible(Event{Source: "driver", Op: op}) {
				t.Layer = "driver"
				t.Lib, t.Symbols = "", ""
				return nil
			}
		}
	}
	return errors.New("no live OFI operations match the filter and --ofi-ops")
}

func (t Target) selectProbes(ps []probe) []probe {
	if t.ofiOps == nil {
		return ps
	}
	return slices.DeleteFunc(ps, func(p probe) bool {
		op := p.cookie & 255
		return op < opMR || op > opTRecv || !slices.Contains(t.ofiOps, opNames[op])
	})
}

type probe struct {
	name           string
	cookie, offset uint64
}

const (
	scalar    = 0
	vector    = 1 << 8
	message   = 2 << 8
	attribute = 3 << 8
)

var driverProbes = []probe{
	{"efa_reg_mr", opReg, 0},
	{"efa_reg_user_mr_dmabuf", opDMA, 0},
	{"efa_dereg_mr", opDereg, 0},
}

// Explicit signatures only. Do not guess offsets for unknown or inlined functions.
func providerProbes() map[string]uint64 {
	m := make(map[string]uint64)
	for _, prefix := range mrPrefixes {
		m[prefix+"reg"] = opMR
		m[prefix+"regv"] = opMR | vector
		m[prefix+"regattr"] = opMR | attribute
	}
	add := func(prefix, name string, op uint64) {
		m[prefix+name] = op | scalar
		m[prefix+name+"v"] = op | vector
		m[prefix+name+"msg"] = op | message
		if op == opWrite || op == opSend || op == opTSend {
			m[prefix+name+"data"] = op
		}
	}
	for _, prefix := range []string{"efa_rdm_rma_", "efa_proto_rma_", "efa_rma_"} {
		add(prefix, "write", opWrite)
		add(prefix, "read", opRead)
	}
	for _, prefix := range []string{"efa_rdm_msg_", "efa_proto_msg_", "efa_ep_"} {
		add(prefix, "send", opSend)
		add(prefix, "recv", opRecv)
	}
	for _, prefix := range []string{"efa_rdm_msg_", "efa_proto_msg_"} {
		add(prefix, "tsend", opTSend)
		add(prefix, "trecv", opTRecv)
	}
	return m
}

// The regular and direct fabrics can populate different fi_ops_mr tables
// in the same image. A match says nothing about which fabric is active.
var mrPrefixes = [...]string{"efa_mr_", "efa_mr_cache_", "efa_rdm_mr_", "efa_proto_mr_"}

func reportMRProbes(out io.Writer, ps []probe) {
	names := make(map[string]bool)
	for _, p := range ps {
		if p.cookie&255 == opMR {
			names[p.name] = true
		}
	}
	for _, prefix := range mrPrefixes {
		fmt.Fprintf(out, "MR symbols prefix=%s reg=%t regv=%t regattr=%t\n",
			prefix, names[prefix+"reg"], names[prefix+"regv"], names[prefix+"regattr"])
	}
}

// Compare GNU build IDs before resolving separate debug symbols against a DSO.
func buildID(f *elf.File) []byte {
	s := f.Section(".note.gnu.build-id")
	if s == nil || s.Size > 1024 {
		return nil
	}
	b, err := s.Data()
	if err != nil || len(b) < 17 || binary.LittleEndian.Uint32(b) != 4 ||
		binary.LittleEndian.Uint32(b[8:]) != 3 || string(b[12:16]) != "GNU\x00" {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b[4:]))
	if n < 1 || n > len(b)-16 {
		return nil
	}
	return b[16 : 16+n]
}

const debugRoot = "/usr/lib/debug"

func debugName(id []byte) string {
	if len(id) < 2 || len(id) > 64 {
		return ""
	}
	name := fmt.Sprintf("%x", id)
	return filepath.Join(".build-id", name[:2], name[2:]+".debug")
}

// Only look up a specific build ID. Never guess by basename or fetch symbols.
func debugFile(root string, id []byte) (string, error) {
	name := debugName(id)
	if name == "" {
		return "", nil
	}
	path := filepath.Join(root, name)
	st, err := os.Stat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("system debug file is not regular")
	}
	return path, nil
}

type providerInspection struct {
	probes []probe
	source string
	id     []byte
}

// An explicit override is authoritative. For a stripped DSO prefer the
// tracer's debug tree, then check the same build ID inside the workload.
func (im providerImage) symbolFile(f *elf.File, id []byte, symbols string) (*elf.File, string, error) {
	if symbols != "" {
		sf, err := elf.Open(symbols)
		return sf, "explicit", err
	}
	if f.Section(".symtab") != nil {
		return f, "image", nil
	}
	path, err := debugFile(debugRoot, id)
	if err != nil {
		return nil, "", err
	}
	if path != "" {
		sf, err := elf.Open(path)
		return sf, "local_debug", err
	}
	if name := debugName(id); im.targetRoot != "" && name != "" {
		sf, err := targetDebugFile(im.targetRoot, filepath.Join(debugRoot, name))
		if err != nil {
			return nil, "", fmt.Errorf("inspect target debug file (check --symbols): %w", err)
		}
		if sf != nil {
			return sf, "target_debug", nil
		}
	}
	return f, "dynamic", nil
}

func (im providerImage) inspect(symbols string) (providerInspection, error) {
	var result providerInspection
	f, err := elf.Open(im.path)
	if err != nil {
		return result, err
	}
	defer f.Close()
	if f.Machine != elf.EM_X86_64 || f.Class != elf.ELFCLASS64 || f.Type != elf.ET_DYN || f.Data != elf.ELFDATA2LSB {
		return result, errors.New("expected x86-64 shared library")
	}
	result.id = buildID(f)
	sf, source, err := im.symbolFile(f, result.id, symbols)
	if err != nil {
		return result, err
	}
	if sf != f {
		defer sf.Close()
		if len(result.id) == 0 || !bytes.Equal(result.id, buildID(sf)) {
			return result, fmt.Errorf("missing or mismatched GNU build IDs for %s symbols, check --symbols", source)
		}
	}
	result.source = source
	result.probes, err = providerOffsets(f, sf)
	return result, err
}

// Resolve offsets against executable segments of the mapped DSO, even
// when the symbol table is in a separate debug file.
func providerOffsets(f, sf *elf.File) ([]probe, error) {
	want := providerProbes()
	syms, err := sf.Symbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return nil, err
	}
	dyn, err := f.DynamicSymbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return nil, err
	}
	var result []probe
	used := make(map[uint64]uint64)
	for _, s := range append(syms, dyn...) {
		cookie, ok := want[s.Name]
		if !ok || s.Section == elf.SHN_UNDEF || elf.ST_TYPE(s.Info) != elf.STT_FUNC {
			continue
		}
		for _, seg := range f.Progs {
			if seg.Type != elf.PT_LOAD || seg.Flags&elf.PF_X == 0 || s.Value < seg.Vaddr || s.Value-seg.Vaddr >= seg.Filesz {
				continue
			}
			off := seg.Off + (s.Value - seg.Vaddr)
			if old, ok := used[off]; ok {
				if old != cookie {
					return nil, fmt.Errorf("ambiguous aliases for %s", s.Name)
				}
				break
			}
			used[off] = cookie
			result = append(result, probe{s.Name, cookie, off})
			break
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].offset < result[j].offset })
	return result, nil
}

func libName(s string) bool {
	b := filepath.Base(s)
	return strings.HasPrefix(b, "libfabric.so") || strings.HasPrefix(b, "libefa-fi.so")
}
