// SPDX-License-Identifier: BSD-2-Clause
//go:build linux && amd64

package trace

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

func TestELFAndMaps(t *testing.T) {
	d := filepath.Join(t.TempDir(), "test  provider")
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	so := filepath.Join(d, "libfabric.so.1")
	debug := so + ".debug"
	src := filepath.Join(d, "test.c")
	err := os.WriteFile(src, []byte(`__attribute__((used,noinline)) static long efa_rdm_rma_writemsg(void){return 0;}
    long unrelated(void){return 42;}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range [][]string{{"cc", "-shared", "-fPIC", "-Wl,--build-id", src, "-o", so}, {"objcopy", "--only-keep-debug", so, debug}, {"strip", "--strip-unneeded", so}} {
		if buf, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, buf)
		}
	}
	if ps, err := probeList(so, ""); err != nil || len(ps) != 0 {
		t.Fatal(ps, err)
	}
	ps, err := probeList(so, debug)
	if err != nil || len(ps) != 1 || ps[0].cookie != opWrite|message || ps[0].offset == 0 {
		t.Fatal(ps, err)
	}
	if _, err := probeList(so, "/bin/sh"); err == nil {
		t.Error("accepted mismatched build ID")
	}
	f, err := os.Open(so)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := unix.Mmap(int(f.Fd()), 0, 4096, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(data)
	if _, err = mappedLibrary(os.Getpid(), so); err != nil {
		t.Fatal(err)
	}
	pinned := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	image, err := mappedLibrary(os.Getpid(), pinned)
	if err != nil || image.path != pinned || image.name != so {
		t.Fatal(image, err)
	}
	var log bytes.Buffer
	logProvider(&log, os.Getpid(), image, ps)
	if !strings.Contains(log.String(), fmt.Sprintf("image=%q probes=1 pid=%d:", so, os.Getpid())) || strings.Contains(log.String(), "/proc/self/fd/") {
		t.Fatal(log.String())
	}
	if _, err = mappedLibrary(os.Getpid(), debug); err == nil {
		t.Fatal("wrong inode accepted")
	}
	if err = checkPID(os.Getpid()); err != nil {
		t.Fatal(err)
	}
}

func TestProbeSpec(t *testing.T) {
	if _, err := loadSpec(0, true, true); err == nil {
		t.Fatal("zero PID")
	}
	spec, err := loadSpec(88, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Programs) != 4 || spec.Maps["events"].Type != ebpf.RingBuf {
		t.Fatal("missing programs/maps")
	}
	var pid uint32
	if err := spec.Variables["target_pid"].Get(&pid); err != nil || pid != 88 {
		t.Fatal(pid, err)
	}
	for name, p := range spec.Programs {
		if p.Type != ebpf.Kprobe {
			t.Fatal(name, p.Type)
		}
		if strings.HasPrefix(name, "u_") && p.AttachType != ebpf.AttachTraceUprobeMulti {
			t.Fatal(name, p.AttachType)
		}
		nr := 0
		for i := range p.Instructions {
			if btf.CORERelocationMetadata(&p.Instructions[i]) != nil {
				nr++
			}
		}
		if nr == 0 {
			t.Fatalf("%s missing CO-RE relocations", name)
		}
	}
	for _, driver := range []bool{false, true} {
		part, err := loadSpec(1, driver, !driver)
		if err != nil || len(part.Programs) != 2 || (part.Programs["k_enter"] != nil) != driver {
			t.Fatal(driver, err)
		}
	}
}

// This check needs no privileges. A CO-RE field relocation on an ALU
// instruction is the telltale offset selection produced by Clang 19.
func TestDriverContextLoads(t *testing.T) {
	spec, err := loadSpec(17, true, false)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, ins := range spec.Programs["k_enter"].Instructions {
		if rel := btf.CORERelocationMetadata(&ins); rel != nil {
			if ins.OpCode.Class() != asm.LdXClass || ins.OpCode.Mode() != asm.MemMode {
				t.Fatalf("driver context field must be loaded directly: %v (%v)", ins, rel)
			}
			count++
		}
	}
	if count < 4 {
		t.Fatalf("expected di, dx, r8 and r9 loads, found %d", count)
	}
}

func TestDriverVerifier(t *testing.T) {
	if os.Getenv("EFADUMP_TEST_VERIFIER") != "1" {
		t.Skip("requires a privileged Linux test worker")
	}
	spec, err := loadSpec(uint32(os.Getpid()), true, false)
	if err != nil {
		t.Fatal(err)
	}
	// Load both programs into the kernel without attaching to any workload.
	c, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(loadError(err, true))
	}
	c.Close()
}

func TestVerifierDiagnostics(t *testing.T) {
	v := &ebpf.VerifierError{Cause: errors.New("rejected"), Log: []string{"first", "middle", "last"}}
	err := fmt.Errorf("wrapped: %w", v)
	if !strings.Contains(loadError(err, false).Error(), "-vv") {
		t.Fatal("missing verbose hint")
	}
	for _, line := range v.Log {
		if !strings.Contains(loadError(err, true).Error(), line) {
			t.Fatal("missing log line", line)
		}
	}
}

func TestRelocations(t *testing.T) {
	path := os.Getenv("EFADUMP_TEST_BTF")
	if path == "" {
		path = "/sys/kernel/btf/vmlinux"
		if _, err := os.Stat(path); err != nil {
			t.Skip("no kernel BTF, set EFADUMP_TEST_BTF to an x86-64 vmlinux BTF file")
		}
	}
	kernel, err := btf.LoadSpec(path)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := loadSpec(17, true, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range spec.Programs {
		var relos []*btf.CORERelocation
		var insts []*asm.Instruction
		for i := range p.Instructions {
			ins := &p.Instructions[i]
			if rel := btf.CORERelocationMetadata(ins); rel != nil {
				relos = append(relos, rel)
				insts = append(insts, ins)
			}
		}
		fixes, err := btf.CORERelocate(relos, []*btf.Spec{kernel}, binary.LittleEndian, spec.Types.TypeID)
		if err != nil {
			t.Fatal(err)
		}
		for i, fix := range fixes {
			if strings.Contains(fix.String(), "poison") {
				t.Fatalf("%s bad relocation %v", name, relos[i])
			}
			if err := fix.Apply(insts[i]); err != nil {
				t.Fatal(name, err)
			}
		}
		t.Logf("%s: %d fixups", name, len(fixes))
	}
}

func TestMRProbeFamilies(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prefixes []string
	}{
		{"rdm", []string{"efa_rdm_mr_"}},
		{"proto", []string{"efa_proto_mr_"}},
		{"base", []string{"efa_mr_"}},
		{"combined", []string{"efa_mr_", "efa_mr_cache_", "efa_rdm_mr_", "efa_proto_mr_"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			so := filepath.Join(dir, "libfabric.so")
			var src strings.Builder
			src.WriteString("long efa_rdm_mr_reg_impl(void) { return 1; }\n")
			want := map[string]uint64{}
			for _, prefix := range tc.prefixes {
				for suffix, shape := range map[string]uint64{"reg": scalar, "regv": vector, "regattr": attribute} {
					name := prefix + suffix
					src.WriteString("static __attribute__((used,noinline)) long " + name + "(void) { return 0; }\n")
					want[name] = opMR | shape
				}
			}
			cmd := exec.Command("cc", "-x", "c", "-shared", "-fPIC", "-Wl,--build-id", "-o", so, "-")
			cmd.Stdin = strings.NewReader(src.String())
			if msg, err := cmd.CombinedOutput(); err != nil {
				t.Fatal(err, string(msg))
			}
			check := func(symbols string) {
				t.Helper()
				ps, err := probeList(so, symbols)
				if err != nil || len(ps) != len(want) {
					t.Fatal(ps, err)
				}
				for _, p := range ps {
					if want[p.name] != p.cookie || p.offset == 0 {
						t.Fatal(p)
					}
				}
			}
			check("")
			out := inspectLibrary(t, so)
			for _, prefix := range mrPrefixes {
				if strings.Contains(out, "prefix="+prefix+" reg=true regv=true regattr=true") != (want[prefix+"reg"] != 0) {
					t.Fatal(out)
				}
			}
			for _, args := range [][]string{{"objcopy", "--only-keep-debug", so, so + ".debug"}, {"strip", "--strip-unneeded", so}} {
				if err := exec.Command(args[0], args[1:]...).Run(); err != nil {
					t.Fatal(err)
				}
			}
			out = inspectLibrary(t, so)
			if !strings.Contains(out, "matched_probes=0") || strings.Contains(out, "regattr=true") {
				t.Fatal(out)
			}
			check(so + ".debug")
		})
	}
}

func TestProtocolProbeShapes(t *testing.T) {
	probes := providerProbes()
	count := 0
	for name, shape := range probes {
		if !strings.HasPrefix(name, "efa_proto_") {
			continue
		}
		count++
		legacy := "efa_rdm_" + strings.TrimPrefix(name, "efa_proto_")
		if old, ok := probes[legacy]; !ok || old != shape {
			t.Fatalf("%s and %s must use the same operation and argument layout", name, legacy)
		}
	}
	if count != 24 {
		t.Fatalf("found %d protocol symbols, expected 3 MR, 14 message and 7 RMA", count)
	}
}

func inspectLibrary(t *testing.T, path string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Doctor(Target{Lib: path}, "", false, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}
