// SPDX-License-Identifier: BSD-2-Clause
package trace

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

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
				err := Doctor(Target{Lib: path}, fabric, true, &out)
				if (err == nil) != (fabric == tc.fabric) {
					t.Fatal(fabric, err)
				}
				var r doctorReport
				if err := json.Unmarshal(out.Bytes(), &r); err != nil || strings.Contains(out.String(), "private") ||
					r.ProviderState != "inspected" || r.SymbolSource != "image" || r.MatchedProbes != tc.count || r.ExpectFabric != fabric || len(r.Families) != 4 {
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
