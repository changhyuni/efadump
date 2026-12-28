// SPDX-License-Identifier: BSD-2-Clause
package placement

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/changhyuni/efadump/internal/testutil"
)

func TestPlacementStages(t *testing.T) {
	for _, tc := range []struct {
		file, expected, finding      string
		allocated, named, candidates int
	}{
		{"shortfall.json", "10", "efa_allocation_shortfall", 2, 2, 8},
		{"shortfall.json", "2", "efa_count_met", 2, 2, 8},
		{"unresolved.json", "10", "efa_identity_unresolved", 10, 2, 8},
		{"restored.json", "10", "efa_count_met", 10, 10, 0},
	} {
		data := testutil.Example(t, "efa-topology", tc.file)
		out, _ := testutil.Run(t, Explain, data, "--expect-efa", tc.expected, "--json")
		var r placementReport
		if json.Unmarshal([]byte(out), &r) != nil || !r.Synthetic || r.Schema != "efadump/efa-allocation/1" ||
			r.Finding != tc.finding || r.Visibility != "unknown" || r.Recognized != tc.named ||
			r.Allocated == nil || *r.Allocated != tc.allocated || r.Unknown == nil || *r.Unknown != tc.candidates ||
			r.Published == nil || *r.Published != 10-tc.candidates || strings.Contains(out, "0000:") {
			t.Fatal(out)
		}
		if r.Finding == "efa_allocation_shortfall" {
			if r.Shortfall == nil || *r.Shortfall != 8 || r.Coverage != "complete" || !strings.Contains(r.Check, "PCI ID") {
				t.Fatal(out)
			}
		} else if r.Shortfall != nil {
			t.Fatal(out)
		}
	}
}

func TestPlacementEvidenceLimits(t *testing.T) {
	var p placementInput
	if err := json.Unmarshal(testutil.Example(t, "efa-topology", "shortfall.json"), &p); err != nil {
		t.Fatal(err)
	}
	check := func(want, skip string) {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := testutil.Run(t, Explain, raw, "--expect-efa", "10")
		if !strings.Contains(out, want) || strings.Contains(out, skip) {
			t.Fatal(out)
		}
	}
	*p.Net.Unknown = 0
	check("discovery filters", "PCI ID database")
	*p.Net.Published = 10
	check("sharing policy", "PCI ID database")
	p.Net.Published, p.Net.Unknown = nil, nil
	check("published_efa=unknown", "PCI ID database")
	p.Net = nil // Pre-extension reports.
	check("minimum_shortfall=8", "published_efa=2")
	*p.Unresolved = 8
	p.Coverage = "partial"
	check("efa_identity_unresolved", "minimum_shortfall")
	request := "2"
	p.Requests["vpc.amazonaws.com/efa"] = &request
	check("mixed_evidence", "minimum_shortfall")
	p.Devices, p.Coverage = p.Devices[:0], "unknown"
	*p.Claims, *p.Unresolved = 0, 0
	check("efa_request_shortfall", "minimum_shortfall")
	request = "10"
	check("request_only", "efa_count_met")
	capacity := 8
	p.NodeAllocatable = &capacity
	check("efa_node_capacity_shortfall", "efa_count_met")
	capacity = 16
	check("efa_node_capacity_sufficient", "efa_count_met")
	check("node_allocatable_efa=16", "process_visibility=confirmed")
	check("recognized_efa counts DRA devices only", "efa_count_met")
	p.NodeAllocatable = nil
	p.Requests["vpc.amazonaws.com/efa"] = nil
	check("insufficient_evidence", "efa_count_met")
}

func TestPlacementRejectsBadInputs(t *testing.T) {
	source := string(testutil.Example(t, "efa-topology", "shortfall.json"))
	for _, input := range []string{
		"", "private", source + source, source + strings.Repeat(" ", 8<<20),
		strings.Replace(source, "placement/1", "placement/9", 1),
		strings.Replace(source, "complete", "private", 1),
		strings.Replace(source, "1a:01.0", "1a:02.0", 1),
		strings.Replace(source, `"allocated_devices": 2`, `"allocated_devices": 5`, 1),
		strings.Replace(source, `"published_efa": 2`, `"published_efa": 1`, 1),
		strings.Replace(source, `"unknown_efa4": 8`, `"unknown_efa4": -1`, 1),
		strings.Replace(source, `"unresolved_devices": 0`, `"unresolved_devices": -1`, 1),
		strings.Replace(source, `"kind": "gpu"`, `"kind": "private"`, 1),
	} {
		if _, err := readPlacement(strings.NewReader(input), 10); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{nil, {"--expect-efa", "-2"}, {"--expect-efa", "10", "--pod", "worker"},
		{"--expect-efa", "2", "--namespace", "n", "--pod", "worker", "--container", "--unexpected"}} {
		var out, log bytes.Buffer
		err := Explain(context.Background(), args, strings.NewReader(source), &out, &log)
		if err == nil || out.Len() != 0 {
			t.Fatal(args)
		}
	}
}

func TestPlacementMissingKubectl(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var out, log bytes.Buffer
	err := Explain(context.Background(), []string{"--namespace", "training", "--pod", "worker",
		"--container", "trainer", "--expect-efa", "2", "--json"}, strings.NewReader(""), &out, &log)
	if err == nil || !strings.Contains(err.Error(), "kubectl on PATH") || out.Len() != 0 || log.Len() != 0 {
		t.Fatal(err, out.String(), log.String())
	}
	// Snapshot replay does not need Python, kubectl or a live cluster.
	data := testutil.Example(t, "efa-topology", "restored.json")
	text, _ := testutil.Run(t, Explain, data, "--expect-efa", "10")
	if !strings.Contains(text, "efa_count_met") {
		t.Fatal(text)
	}
}

func TestPlacementReadOnlyCommand(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires Python 3")
	}
	dir := t.TempDir()
	if err := os.Symlink(python, filepath.Join(dir, "python3")); err != nil {
		t.Fatal(err)
	}
	// The embedded script has only the test kubectl in PATH.
	t.Setenv("PATH", dir)
	mock := filepath.Join(dir, "kubectl")
	const script = `#!/bin/sh
case "$*" in
"get pod worker -n training --request-timeout=15s -o json")
echo '{"metadata":{"namespace":"training","name":"worker","uid":"private-uid"},"spec":{"nodeName":"private-node","containers":[{"name":"trainer","resources":{"claims":[{"name":"net"}]}}],"resourceClaims":[{"name":"net","resourceClaimName":"claim"}]},"status":{"containerStatuses":[{"name":"trainer","containerID":"private-id","state":{"running":{}}}]}}' ;;
"get resourceclaim claim -n training --request-timeout=15s -o json")
echo '{"metadata":{"namespace":"training","name":"claim"},"status":{"reservedFor":[{"uid":"private-uid","resource":"pods","name":"worker"}],"allocation":{"devices":{"results":[{"driver":"dra.net","pool":"pool","request":"net","device":"private-device"}]}}}}' ;;
"get resourceslices --field-selector spec.nodeName=private-node,spec.driver=dra.net --request-timeout=15s -o json")
echo '{"items":[{"metadata":{"name":"private-slice"},"spec":{"nodeName":"private-node","driver":"dra.net","pool":{"name":"pool","resourceSliceCount":1,"generation":1},"devices":[{"name":"private-device","attributes":{"pciDevice":{"string":"Elastic Fabric Adapter (EFA)"}}}]}}]}' ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(mock, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	args := []string{"--expect-efa", "2", "--namespace", "training", "--pod", "worker", "--container", "trainer"}
	out, log := testutil.Run(t, Explain, nil, args...)
	if !strings.Contains(out, "minimum_shortfall=1") || !strings.Contains(out, "recognized_efa=1") || strings.Contains(out+log, "private") {
		t.Fatal(out, log)
	}
	for _, tc := range []struct{ status, hint string }{
		{`{"phase":"Succeeded","message":"private"}`, "Pod completed"},
		{`{"phase":"Failed"}`, "phase Failed"},
		{`{"phase":"Pending"}`, "Pod is Pending"},
		{`{"phase":"Running","containerStatuses":[{"name":"trainer","state":{"terminated":{"reason":"Completed"}}}]}`, "container completed"},
		{`{"phase":"Running","containerStatuses":[{"name":"trainer","state":{"terminated":{"reason":"private"}}}]}`, "container terminated"},
		{`{"phase":"Running","containerStatuses":[]}`, "not running"},
	} {
		stub := "#!/bin/sh\necho private >&2\n" +
			`echo '{"metadata":{"namespace":"training","name":"worker","uid":"private-uid"},"spec":{"containers":[{"name":"trainer"}]},"status":` + tc.status + "}'\n"
		if err := os.WriteFile(mock, []byte(stub), 0700); err != nil {
			t.Fatal(err)
		}
		var out, log bytes.Buffer
		err := Explain(context.Background(), append(args, "--json"), bytes.NewReader(nil), &out, &log)
		if err == nil || !strings.Contains(err.Error(), tc.hint) || strings.Contains(err.Error(), "private") || out.Len() != 0 || log.Len() != 0 {
			t.Fatal(tc.hint, err, out.String(), log.String())
		}
	}
	if err := os.WriteFile(mock, []byte("#!/bin/sh\necho private >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err = Explain(context.Background(), args, bytes.NewReader(nil), &stdout, &stderr)
	if err == nil || stdout.Len() != 0 || strings.Contains(err.Error()+stderr.String(), "private") {
		t.Fatal(err, stdout.String())
	}
}
