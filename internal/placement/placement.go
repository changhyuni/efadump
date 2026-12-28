// SPDX-License-Identifier: BSD-2-Clause
package placement

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/changhyuni/efadump/examples/kubernetes"
	"github.com/changhyuni/efadump/internal/host"
)

const Usage = `Usage: efadump explain placement --expect-efa N [--json] < placement.json
       efadump explain placement --expect-efa N --namespace NS --pod POD --container NAME [--json]
  Set the minimum EFA count for one container. Supply all three names for
  read-only inspection with Python 3 and kubectl in the current context.
`

var resourceName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)

type placementInput struct {
	NodeAllocatable *int               `json:"node_allocatable_efa,omitempty"`
	Schema          string             `json:"schema"`
	Synthetic       bool               `json:"synthetic"`
	Requests        map[string]*string `json:"requests"`
	Claims          *int               `json:"claims"`
	Unresolved      *int               `json:"unresolved_devices"`
	Coverage        string             `json:"dra_root_coverage"`
	Devices         []struct {
		Kind string `json:"kind"`
		PCI  string `json:"pci"`
	} `json:"devices"`
	Net *struct {
		Allocated *int `json:"allocated_devices"`
		Published *int `json:"published_efa"`
		Unknown   *int `json:"unknown_efa4"`
	} `json:"dra_net"`
}

type placementReport struct {
	NodeAllocatable *int   `json:"node_allocatable_efa,omitempty"`
	Schema          string `json:"schema"`
	Synthetic       bool   `json:"synthetic"`
	Expected        int    `json:"expected_efa"`
	Requested       *int   `json:"requested_efa"`
	Allocated       *int   `json:"allocated_net"`
	Recognized      int    `json:"recognized_efa"`
	Published       *int   `json:"published_efa"`
	Unknown         *int   `json:"unknown_efa4"`
	Shortfall       *int   `json:"minimum_shortfall,omitempty"`
	Coverage        string `json:"dra_root_coverage"`
	Visibility      string `json:"process_visibility"`
	Finding         string `json:"finding"`
	Check           string `json:"check"`
}

var errPlacement = errors.New("expected a consistent efadump/placement/1 snapshot of at most 8 MiB")

func readPlacement(src io.Reader, expected int) (*placementReport, error) {
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(src, limit+1))
	var p placementInput
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &p) != nil ||
		p.Schema != "efadump/placement/1" || p.Claims == nil || *p.Claims < 0 ||
		p.Requests == nil || p.Devices == nil || p.Unresolved == nil || *p.Unresolved < 0 ||
		(p.Coverage != "unknown" && p.Coverage != "partial" && p.Coverage != "complete") ||
		(*p.Claims == 0 && (len(p.Devices) > 0 || *p.Unresolved != 0 || p.Net != nil)) {
		return nil, errPlacement
	}
	r := &placementReport{Schema: "efadump/efa-allocation/1", Expected: expected,
		Synthetic: p.Synthetic, Coverage: p.Coverage, Visibility: "unknown"}
	if v := p.Requests["vpc.amazonaws.com/efa"]; v != nil {
		n, err := strconv.Atoi(*v)
		if err != nil || n < 0 {
			return nil, errors.New("expected an integer EFA resource request")
		}
		r.Requested = &n
	}
	if p.NodeAllocatable != nil {
		if *p.NodeAllocatable < 0 || r.Requested == nil || p.Net != nil {
			return nil, errPlacement
		}
		r.NodeAllocatable = p.NodeAllocatable
	}
	seen := map[string]bool{}
	for _, d := range p.Devices {
		if d.Kind != "gpu" && d.Kind != "efa" {
			return nil, errPlacement
		}
		if d.PCI != "" {
			pci, err := host.NormalizePCI(d.PCI)
			if err != nil || seen[pci] {
				return nil, errPlacement
			}
			seen[pci] = true
		}
		if d.Kind == "efa" {
			r.Recognized++
		}
	}
	if n := p.Net; n != nil {
		if n.Allocated == nil || *n.Allocated < r.Recognized || *n.Allocated-r.Recognized > *p.Unresolved ||
			(n.Published == nil) != (n.Unknown == nil) ||
			(n.Published != nil && (*n.Published < r.Recognized || *n.Unknown < 0)) {
			return nil, errPlacement
		}
		r.Allocated, r.Published, r.Unknown = n.Allocated, n.Published, n.Unknown
	} else if r.Recognized > 0 && *p.Unresolved == 0 {
		// Old reports omitted driver totals. Unresolved entries can belong to any driver.
		r.Allocated = &r.Recognized
	}
	r.diagnose(*p.Unresolved)
	return r, nil
}

func (r *placementReport) diagnose(unresolved int) {
	switch {
	case r.Requested != nil && *r.Requested > 0 && (r.Allocated != nil || r.Recognized > 0 || unresolved > 0):
		r.Finding, r.Check = "mixed_evidence", "Check the device plugin request and DRA assignments separately. Do not add their counts."
	case r.Allocated != nil && *r.Allocated < r.Expected:
		// Even if every unidentified dra.net device is an EFA, there are too few.
		gap := r.Expected - *r.Allocated
		r.Shortfall, r.Finding = &gap, "efa_allocation_shortfall"
		r.Check = "Inspect the container's ResourceClaim request, DeviceClass and sharing policy."
		if r.Published == nil {
			r.Check = "Refresh the ResourceSlices and compare the claim with this worker's EFA inventory."
		} else if *r.Published < r.Expected {
			r.Check = "Compare efadump devices on the worker with DRANET discovery filters and the DeviceClass."
		}
	case r.Recognized >= r.Expected:
		r.Finding, r.Check = "efa_count_met", "Check process discovery with efadump explain nccl and verify traffic independently."
	case r.Allocated != nil || unresolved > 0:
		r.Finding, r.Check = "efa_identity_unresolved", "Check device identities and refresh the latest complete ResourceSlice generation."
	case r.Requested != nil && *r.Requested < r.Expected:
		r.Finding, r.Check = "efa_request_shortfall", "Review the container's EFA request and limit. The actual allocation is unknown."
	case r.NodeAllocatable != nil && *r.NodeAllocatable < *r.Requested:
		r.Finding, r.Check = "efa_node_capacity_shortfall", "The worker advertises fewer EFAs than requested. Check the device plugin and device health. Container visibility is unknown."
	case r.NodeAllocatable != nil:
		r.Finding, r.Check = "efa_node_capacity_sufficient", "Node capacity covers the request. recognized_efa counts DRA devices only. Run efadump devices in the workload container to check visibility."
	case r.Requested != nil:
		r.Finding, r.Check = "request_only", "Node allocatable is unavailable. Check node read access or provide a fresh snapshot. A request cannot confirm allocation."
	default:
		r.Finding, r.Check = "insufficient_evidence", "Check the target container and how it requests EFA devices."
	}
	if r.Unknown != nil && *r.Unknown > 0 && r.Recognized < r.Expected {
		r.Check += " Some node entries match the unknown EFA4 pattern. Check the DRANET PCI ID database and name selectors."
	}
}

func livePlacement(ctx context.Context, ns, pod, container string, expected int) (*placementReport, error) {
	if _, err := exec.LookPath("kubectl"); err != nil {
		return nil, errors.New("live placement requires kubectl on PATH. Run on a configured client with Python 3 and kubectl or supply a saved placement snapshot on stdin")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", kubernetes.PlacementScript, "--namespace", ns, "--pod", pod, "--container", container)
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, errors.New("cannot start Python 3, check PATH or supply a placement snapshot on stdin")
	}
	r, parseErr := readPlacement(pipe, expected)
	pipe.Close()
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Only interpret known helper exit codes. Never include kubectl
		// stderr or an arbitrary Pod status message in diagnostics.
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case 20:
				return nil, errors.New("Pod completed (phase Succeeded). Live inspection requires a running Pod. Retry during the next run or use a saved placement snapshot")
			case 21:
				return nil, errors.New("Pod failed (phase Failed). Inspect a running Pod or use a saved placement snapshot")
			case 22:
				return nil, errors.New("Pod is Pending. Wait for the selected container to start")
			case 23:
				return nil, errors.New("selected regular container is absent from the Pod spec. Check --container")
			case 24:
				return nil, errors.New("selected container completed. Inspect it while running or use a saved placement snapshot")
			case 25:
				return nil, errors.New("selected container terminated. Inspect it while running or use a saved placement snapshot")
			case 26:
				return nil, errors.New("selected container is not running. Wait for it to start")
			}
		}
		return nil, errors.New("placement inspection failed, check kubectl context, read access, running container and reserved claims")
	}
	return r, parseErr
}

func countLabel(n *int) string {
	if n == nil {
		return "unknown"
	}
	return strconv.Itoa(*n)
}

// Explain compares a container allocation with the expected EFA count.
func Explain(ctx context.Context, args []string, in io.Reader, dst, log io.Writer) error {
	fs := flag.NewFlagSet("explain placement", flag.ContinueOnError)
	fs.SetOutput(log)
	fs.Usage = func() { fmt.Fprint(log, Usage) }
	asJSON := fs.Bool("json", false, "print one JSON object")
	expected := fs.Int("expect-efa", 0, "minimum EFA count for this container")
	ns := fs.String("namespace", "", "Pod namespace")
	pod := fs.String("pod", "", "running Pod")
	container := fs.String("container", "", "regular container")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	live := false
	fs.Visit(func(f *flag.Flag) {
		live = live || f.Name == "namespace" || f.Name == "pod" || f.Name == "container"
	})
	if fs.NArg() != 0 || *expected < 1 || live && (!resourceName.MatchString(*ns) || !resourceName.MatchString(*pod) || !resourceName.MatchString(*container)) {
		return errors.New(strings.TrimSpace(Usage))
	}
	var r *placementReport
	var err error
	if live {
		r, err = livePlacement(ctx, *ns, *pod, *container, *expected)
	} else {
		r, err = readPlacement(in, *expected)
	}
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(dst).Encode(r)
	}
	var out strings.Builder
	if r.Synthetic {
		out.WriteString("DEMO (synthetic)\n")
	}
	fmt.Fprintf(&out, "expected_efa=%d requested_efa=%s allocated_net=%s recognized_efa=%d", r.Expected, countLabel(r.Requested), countLabel(r.Allocated), r.Recognized)
	if r.NodeAllocatable != nil {
		fmt.Fprintf(&out, " node_allocatable_efa=%d", *r.NodeAllocatable)
	}
	if r.Shortfall != nil {
		fmt.Fprintf(&out, " minimum_shortfall=%d", *r.Shortfall)
	}
	fmt.Fprintf(&out, "\nnode published_efa=%s unknown_efa4=%s\ndra_root_coverage=%s process_visibility=unknown\n  %s  %s\n",
		countLabel(r.Published), countLabel(r.Unknown), r.Coverage, r.Finding, r.Check)
	_, err = io.WriteString(dst, out.String())
	return err
}
