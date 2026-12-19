// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestDoctorJSON(t *testing.T) {
	out, _ := cli(t, nil, "doctor", "--json")
	var r doctorReport
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Schema != "efadump/doctor/1" ||
		r.ProviderState != "not_requested" || r.Families != nil || strings.Contains(out, "/sys/") {
		t.Fatal(err, out)
	}
	for _, args := range [][]string{
		{"--expect-fabric", "efa"}, {"--expect-fabric", "auto", "--pid", "1"}, {"--symbols", "only.debug"},
	} {
		if err := run(context.Background(), append([]string{"doctor"}, args...), nil, io.Discard, io.Discard); err == nil {
			t.Fatal("accepted", args)
		}
	}
	// The test binary has no libfabric dependency. PID-only checks are
	// advisory unless a fabric is explicitly required.
	pid := strconv.Itoa(os.Getpid())
	out, _ = cli(t, nil, "doctor", "--pid", pid, "--json")
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.ProviderState != "unresolved" || strings.Contains(out, "/proc/") {
		t.Fatal(err, out)
	}
}

func TestDoctorReferenceFamilies(t *testing.T) {
	for _, tc := range []struct {
		family, fabric string
		count          int
	}{
		{"base", "efa-direct", 17}, {"rdm", "efa", 24}, {"proto", "efa", 24},
	} {
		t.Run(tc.family, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "private-image.so")
			var src strings.Builder
			src.WriteString("void private_symbol(void) {}\n")
			for name := range providerProbes() {
				if probeFamily(name) == tc.family {
					src.WriteString("void " + name + "(void) {}\n")
				}
			}
			cmd := exec.Command("cc", "-x", "c", "-shared", "-fPIC", "-o", path, "-")
			cmd.Stdin = strings.NewReader(src.String())
			if msg, err := cmd.CombinedOutput(); err != nil {
				t.Fatal(err, string(msg))
			}
			for _, fabric := range []string{"efa", "efa-direct"} {
				var out bytes.Buffer
				args := []string{"doctor", "--lib", path, "--expect-fabric", fabric, "--json"}
				err := run(context.Background(), args, nil, &out, io.Discard)
				if (err == nil) != (fabric == tc.fabric) {
					t.Fatal(args, err)
				}
				var r doctorReport
				if err := json.Unmarshal(out.Bytes(), &r); err != nil || strings.Contains(out.String(), "private") ||
					r.ProviderState != "inspected" || r.MatchedProbes != tc.count || r.ExpectFabric != fabric || len(r.Families) != 4 {
					t.Fatal(err, out.String())
				}
				for name, expected := range map[string]int{"base": 17, "proto": 24, "rdm": 24, "cache": 3} {
					got := r.Families[name]
					if got == nil || got.Expected != expected || got.Missing == nil || !sort.StringsAreSorted(got.Missing) ||
						got.Matched+len(got.Missing) != expected || (got.Matched == expected) != (name == tc.family) {
						t.Fatal(name, got)
					}
				}
			}
		})
	}
}

func TestDoctorRejectsMixedFamilies(t *testing.T) {
	var ps []probe
	for name := range providerProbes() {
		if name != "efa_proto_mr_reg" && name != "efa_rdm_mr_regv" {
			ps = append(ps, probe{name: name}, probe{name: name})
		}
	}
	r := doctorReport{Families: symbolCoverage(ps), ExpectFabric: "efa"}
	if r.checkFabric() == nil || r.Families["proto"].Matched != 23 || r.Families["rdm"].Matched != 23 {
		t.Fatal("partial families or duplicate symbols satisfied the reference")
	}
}
