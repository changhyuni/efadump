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
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxTargets = 16

// Target selects a fixed set of host processes and the requested probe layers.
type Target struct {
	BufferKiB           int
	VerboseVerifier     bool
	PID                 int
	Additional          []int
	Comm, Cgroup        string
	Wait                bool
	WaitTimeout         time.Duration
	Expected            int
	start               string
	Lib, Symbols, Layer string
}

// Flags registers the process and library selectors shared by trace and doctor.
func (t *Target) Flags(f *flag.FlagSet) {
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
	f.StringVar(&t.Lib, "lib", "", "mapped provider library")
	f.StringVar(&t.Symbols, "symbols", "", "matching provider debug file")
}

// ValidateSelection runs before creating the destination capture.
func (t Target) ValidateSelection() error {
	if (t.PID != 0) == (t.Comm != "") {
		return errors.New("live capture requires --pid HOST_PID or --comm NAME")
	}
	if t.Comm == "" && (t.Cgroup != "" || t.Wait || t.Expected != 1) {
		return errors.New("--wait, --cgroup and --expect-pids require --comm")
	}
	if len(t.Comm) > 15 || strings.ContainsAny(t.Comm, "/\x00\r\n") {
		return errors.New("--comm requires an exact task name of up to 15 bytes")
	}
	if t.Cgroup != "" && (t.Cgroup == "/" || !filepath.IsAbs(t.Cgroup) || filepath.Clean(t.Cgroup) != t.Cgroup || strings.ContainsAny(t.Cgroup, "\x00\r\n")) {
		return errors.New("use an absolute non-root cgroup v2 path")
	}
	if t.Expected < 1 || t.Expected > maxTargets || (t.Expected > 1 && t.Cgroup == "") {
		return errors.New("use --expect-pids 1..16 and select --cgroup for multiple matches")
	}
	if t.Wait && t.WaitTimeout <= 0 {
		return errors.New("--wait-timeout must be positive")
	}
	if max(t.Expected, 1+len(t.Additional))*t.BufferKiB > 262144 {
		return errors.New("combined ring buffers may not exceed 256 MiB")
	}
	return nil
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

// Search the system debug tree only. Never contact a symbol server or
// trust an adjacent DSO by filename. probeList verifies the actual build ID.
func debugFile(root string, id []byte) (string, error) {
	if len(id) < 2 || len(id) > 64 {
		return "", nil
	}
	name := fmt.Sprintf("%x", id)
	path := filepath.Join(root, ".build-id", name[:2], name[2:]+".debug")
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

func probeList(path, symbols string) ([]probe, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if f.Machine != elf.EM_X86_64 || f.Class != elf.ELFCLASS64 || f.Type != elf.ET_DYN || f.Data != elf.ELFDATA2LSB {
		return nil, errors.New("expected x86-64 shared library")
	}
	sf := f
	if symbols == "" && f.Section(".symtab") == nil {
		symbols, err = debugFile("/usr/lib/debug", buildID(f))
		if err != nil {
			return nil, err
		}
	}
	if symbols != "" {
		sf, err = elf.Open(symbols)
		if err != nil {
			return nil, err
		}
		defer sf.Close()
		if len(buildID(f)) == 0 || !bytes.Equal(buildID(f), buildID(sf)) {
			return nil, errors.New("missing or mismatched GNU build IDs for --symbols")
		}
	}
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
