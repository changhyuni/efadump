package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

func TestHookAllowlist(t *testing.T) {
	const input = `private application message secret_007
libfabric:8:1750000000::sockets:ep_data:trace_send():67<trace> buf 0xaaaa len 17 addr 1
libfabric:7:1750000000::efa:domain:trace_mr_regattr():100<trace> mr 0xaaaa len 128 flags 0x0
fi_mr_attr:
    mr_iov: 0xaaaa
    access: [ FI_REMOTE_READ, FI_REMOTE_WRITE ]
    requested_key: 0xabcd
    iface: FI_HMEM_CUDA
libfabric:7:1750000001::efa:ep_data:trace_writedata():81<trace> buf 0xaaaa len 64 addr 1 raddr 987654321 key 0xabcd ctx 0xbbbb
libfabric:7:1750000001::efa:cq:trace_cq_read():100<trace> ctx 0xbbbb flags 0x400 len 32
libfabric:7:1750000001::efa:cq:trace_cq_readerr():101<trace> ctx 0xaaaa flags 0x400, len 32 buf 0xaaaa err 5 (secret_007) prov_errno 22 (secret_007)
libfabric:8:1750000002::efa:ep_data:trace_send():41<trace> buf 0xaaaa len 999 addr 2
libfabric:7:1750000002::efa:domain:trace_mr_regattr():101<trace> mr 0xaaaa len 987654321 flags 0x10000000000
`
	var b bytes.Buffer
	o := &output{dst: &b, json: true}
	if err := hook(strings.NewReader(input), o, "efa", 7); err != nil {
		t.Fatal(err)
	}
	if o.shown != 5 || o.failed != 1 || o.partial != 1 {
		t.Fatalf("counts: %+v", o)
	}
	for _, s := range []string{"secret", "0x", "987654321", "requested_key", "raddr", "sockets", "999", "ctx"} {
		if strings.Contains(b.String(), s) {
			t.Errorf("unexpected value %q in %s", s, b.String())
		}
	}
	var got []Event
	d := json.NewDecoder(&b)
	for d.More() {
		var e Event
		if err := d.Decode(&e); err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	if got[0].HMEM != "CUDA" || got[0].Remote != "RW" || got[1].Op != "WRITE" || *got[1].Bytes != 64 ||
		got[2].Status != "completion" || got[3].CQErr != 5 || got[3].ProvErr != 22 || !got[4].DMABuf || got[4].Bytes != nil {
		t.Fatalf("%+v", got)
	}
}
func TestHookFailsClosed(t *testing.T) {
	for _, s := range []string{"", "private data", strings.Repeat("k", 1<<20+1),
		"libfabric:1:1750000000::efa:ep_data:trace_unknown():41<trace> buf 0x1 len 20"} {
		if err := hook(strings.NewReader(s), &output{dst: io.Discard}, "efa", 0); err == nil {
			t.Error("accepted invalid input")
		}
	}
}
func TestWire(t *testing.T) {
	w := wire{PID: 11, TID: 16, EndNS: 500, ElapsedNS: 40, Op: opWrite, Size: 1024, Bits: lenOK, RC: -11}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, w); err != nil {
		t.Fatal(err)
	}
	ev, err := decode(buf.Bytes(), time.Unix(0, 0), 11)
	if err != nil || ev.Status != "retry" || *ev.Bytes != 1024 || ev.At.UnixNano() != 500 || *ev.CallNS != 40 {
		t.Fatal(ev, err)
	}
	if _, err := decode(buf.Bytes(), time.Time{}, 12); err == nil {
		t.Fatal("wrong PID")
	}
	if _, err := decode(buf.Bytes()[1:], time.Time{}, 11); err == nil {
		t.Fatal("truncated event")
	}
	w.Op = opDMA
	w.RC = 0
	w.Tag = 10
	w.Bits |= accessOK | remoteW | isDMABuf
	e, _ := w.event(time.Time{}, 11)
	if e.MR != "ma" || !e.DMABuf || e.HMEM != "" || e.Remote != "W" || e.Source != "driver" {
		t.Fatal(e)
	}
}
func TestCLI(t *testing.T) {
	for _, args := range [][]string{{"trace"}, {"trace", "--pid", "-1"}, {"trace", "--layer", "invalid", "--pid", "1"}, {"counters", "--device", "../any"}, {"hook", "--provider", "any"}, {"doctor", "--symbols", "alone"}, {"demo", "unexpected"}} {
		if err := run(context.Background(), args, strings.NewReader(""), io.Discard, io.Discard); err == nil {
			t.Fatal(args)
		}
	}
	var b bytes.Buffer
	err := run(context.Background(), []string{"demo", "--errors", "--min-bytes", "9999999", "--json"}, strings.NewReader(""), &b, io.Discard)
	if err != nil || strings.Count(b.String(), "\n") != 1 || !strings.Contains(b.String(), `"synthetic":true`) || !strings.Contains(b.String(), "retry") {
		t.Fatal(err, b.String())
	}
}
func TestCounters(t *testing.T) {
	dir := t.TempDir()
	if _, err := snapshot(dir, portMetrics); err == nil {
		t.Fatal("empty directory")
	}
	if err := os.WriteFile(filepath.Join(dir, "retrans_pkts"), []byte("4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := snapshot(dir, portMetrics)
	if err != nil || s["retrans_pkts"] != 4 {
		t.Fatal(s, err)
	}
	d, r := delta(map[string]uint64{"rx_bytes": 10, "rx_drops": 12}, map[string]uint64{"rx_bytes": 110, "rx_drops": 1, "send_wrs": 8}, portMetrics)
	if len(d) != 1 || d["rx_bytes"] != 100 || len(r) != 1 || r[0] != "rx_drops" {
		t.Fatal(d, r)
	}
}
func TestELFAndMaps(t *testing.T) {
	d := t.TempDir()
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
			out, _ := cli(t, nil, "doctor", "--lib", so)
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
			out, _ = cli(t, nil, "doctor", "--lib", so)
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
