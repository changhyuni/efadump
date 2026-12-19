package main

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type target struct {
	bufferKiB           int
	pid                 int
	lib, symbols, layer string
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
	for _, prefix := range []string{"efa_rdm_rma_", "efa_rma_"} {
		add(prefix, "write", opWrite)
		add(prefix, "read", opRead)
	}
	for _, prefix := range []string{"efa_rdm_msg_", "efa_ep_"} {
		add(prefix, "send", opSend)
		add(prefix, "recv", opRecv)
	}
	add("efa_rdm_msg_", "tsend", opTSend)
	add("efa_rdm_msg_", "trecv", opTRecv)
	return m
}

// The regular and direct fabrics can populate different fi_ops_mr tables
// in the same image. A match says nothing about which fabric is active.
var mrPrefixes = [...]string{"efa_mr_", "efa_mr_cache_", "efa_rdm_mr_"}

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

// Attach to the exact device and inode mapped into the selected process.
// --lib accepts the host's path to the same inode when mount namespaces differ.
func mappedLibrary(pid int, specified string) (string, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	found := map[string]string{}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || !strings.Contains(fields[1], "x") {
			continue
		}
		name := strings.Join(fields[5:], " ")
		if !filepath.IsAbs(name) || !libName(name) || strings.HasSuffix(name, " (deleted)") {
			continue
		}
		path := specified
		if path == "" {
			path = fmt.Sprintf("/proc/%d/root%s", pid, filepath.Clean(name))
		}
		st, err := os.Stat(path)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		raw := st.Sys().(*syscall.Stat_t)
		var major, minor uint32
		if _, err := fmt.Sscanf(fields[3], "%x:%x", &major, &minor); err != nil {
			continue
		}
		if raw.Ino != mustInode(fields[4]) || major != unix.Major(raw.Dev) || minor != unix.Minor(raw.Dev) {
			continue
		}
		found[fields[3]+":"+fields[4]] = path
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if len(found) == 0 {
		return "", errors.New("no matching mapped libfabric.so or libefa-fi.so inode, check the host PID and --lib")
	}
	if len(found) > 1 {
		return "", errors.New("multiple mapped libfabric/provider images, select one with --lib")
	}
	for _, v := range found {
		return v, nil
	}
	return "", errors.New("no library selected")
}
func mustInode(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }

func checkPID(pid int) error {
	if pid < 1 || pid > 1<<31-1 {
		return errors.New("a positive host process ID is required (--pid)")
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Tgid:") && strings.TrimSpace(line[5:]) == strconv.Itoa(pid) {
			return nil
		}
	}
	return errors.New("use the host thread group leader PID, not a worker TID")
}
func doctor(t target, out io.Writer) error {
	if t.pid != 0 {
		if err := checkPID(t.pid); err != nil {
			return err
		}
	}
	for _, path := range []string{"/sys/kernel/btf/vmlinux", "/sys/module/efa", "/sys/class/infiniband"} {
		_, err := os.Stat(path)
		fmt.Fprintf(out, "%s present=%t\n", path, err == nil)
	}
	devs, _ := filepath.Glob("/sys/class/infiniband/*/ports/*/hw_counters")
	for _, d := range devs {
		fmt.Fprintln(out, "counter directory", d)
	}
	if f, err := os.Open("/proc/kallsyms"); err == nil {
		defer f.Close()
		found := map[string]bool{}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			if !strings.Contains(scanner.Text(), " efa_") {
				continue
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) >= 3 {
				found[fields[2]] = true
			}
		}
		for _, p := range driverProbes {
			fmt.Fprintf(out, "%s listed=%t\n", p.name, found[p.name])
		}
	} else {
		fmt.Fprintln(out, "kernel symbol listing unavailable")
	}
	path := t.lib
	if t.pid != 0 {
		var err error
		path, err = mappedLibrary(t.pid, t.lib)
		if err != nil {
			fmt.Fprintln(out, "OFI:", err)
			if t.lib != "" || t.symbols != "" {
				return err
			}
			return nil
		}
	}
	if path == "" {
		if t.symbols != "" {
			return errors.New("--symbols also needs --lib or --pid")
		}
		return nil
	}
	ps, err := probeList(path, t.symbols)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "OFI image=%q matched_probes=%d\n", path, len(ps))
	reportMRProbes(out, ps)
	if len(ps) == 0 {
		fmt.Fprintln(out, "No supported function symbols. Use matching --symbols debuginfo or the hook command.")
	}
	for _, p := range ps {
		fmt.Fprintln(out, " ", p.name)
	}
	return nil
}
