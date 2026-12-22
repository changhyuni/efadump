// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/changhyuni/efadump/internal/trace"
)

const MRUsage = `Usage: efadump explain mr -r FILE [--pid PID] [--counters FILE] [--json]
  Compare the longest paired driver MR with per-port counter windows from
  the same host. Collect counters --json without --sum or --nonzero.
  Port activity cannot identify a particular job or memory buffer.
`

type mrEvidence struct {
	Schema       string `json:"schema"`
	Synthetic    bool   `json:"synthetic"`
	Registered   uint64 `json:"mr_registered"`
	Paired       uint64 `json:"mr_paired"`
	Unpaired     uint64 `json:"mr_unpaired"`
	Peak         uint64 `json:"mr_peak"`
	Span         int64  `json:"mr_reg_span_ns"`
	Max          int64  `json:"mr_max_ns"`
	RegBytes     string `json:"mr_reg_bytes"`
	DMABytes     string `json:"mr_dmabuf_bytes"`
	InvalidDereg uint64 `json:"mr_dereg_einval"`
	Used         int    `json:"usable_port_windows"`
	Active       int    `json:"active_port_windows"`
	Excluded     int    `json:"excluded_rows"`
	Finding      string `json:"finding"`
	JobTraffic   string `json:"job_traffic"`
	Check        string `json:"check"`
}

// A port-wide byte delta corroborates activity only within its own window.
// Whole-window containment avoids attributing traffic before or after an MR.
// Never merge separate ranks into a fictitious, longer lifetime.
func (r *mrEvidence) correlate(in io.Reader, s *mrStats) error {
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		var row struct {
			Time    time.Time          `json:"time"`
			Scope   string             `json:"scope"`
			Device  string             `json:"device"`
			Port    int                `json:"port"`
			Devices int                `json:"devices"`
			Window  int64              `json:"window_ns"`
			Cached  bool               `json:"may_be_cached"`
			Delta   map[string]*uint64 `json:"delta"`
			Missing []string           `json:"missing"`
			Reset   []string           `json:"reset"`
		}
		if json.Unmarshal(scan.Bytes(), &row) != nil || row.Time.IsZero() || row.Device == "" || row.Scope != "port" ||
			row.Devices != 0 || row.Port < 1 || row.Window <= 0 || row.Delta == nil {
			return errors.New("expected per-port counters --json with window_ns, without --sum")
		}
		tx, rx := row.Delta["tx_bytes"], row.Delta["rx_bytes"]
		if s.synthetic || s.maxLife == 0 || row.Cached || len(row.Reset)+len(row.Missing) > 0 || tx == nil || rx == nil ||
			row.Time.After(s.windowEnd) || row.Time.Add(-time.Duration(row.Window)).Before(s.windowStart) {
			r.Excluded++
			continue
		}
		r.Used++
		if *tx > 0 || *rx > 0 {
			r.Active++
		}
	}
	if scan.Err() != nil {
		return errors.New("cannot read counter rows or line exceeds 1 MiB")
	}
	return nil
}

// ExplainMR reports evidence and never infers a transport from arbitrary MR thresholds.
func ExplainMR(args []string, in io.Reader, dst, log io.Writer) error {
	fs := flag.NewFlagSet("explain mr", flag.ContinueOnError)
	fs.SetOutput(log)
	fs.Usage = func() { fmt.Fprint(log, MRUsage) }
	path := fs.String("r", "", "efadump capture")
	pid := fs.Int("pid", 0, "restrict registrations to one host PID")
	counters := fs.String("counters", "", "per-port JSON Lines from the same worker")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	invalid := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "pid" && (*pid < 1 || *pid > 1<<31-1) || f.Name == "counters" && *counters == "" {
			invalid = true
		}
	})
	if invalid || fs.NArg() != 0 || *path == "" || *path == "-" && *counters == "-" {
		return errors.New(MRUsage)
	}
	var s mrStats
	if *pid > 0 {
		s.process = func(e trace.Event) bool { return int(e.PID) == *pid }
	}
	o := &output{countOnly: true, regions: &s}
	if err := readInputs(*path, "", in, o); err != nil {
		return err
	}
	r := mrEvidence{
		Schema: "efadump/mr-evidence/1", Synthetic: s.synthetic, JobTraffic: "unconfirmed",
		Registered: s.registered, Paired: s.closed, Unpaired: s.unpaired + uint64(len(s.active)), Peak: s.peak,
		Span: s.lastReg.Sub(s.firstReg).Nanoseconds(), Max: s.maxLife.Nanoseconds(),
		RegBytes: s.reg.size(), DMABytes: s.dma.size(), InvalidDereg: s.invalidDereg,
	}
	if *counters != "" {
		src := in
		if *counters != "-" {
			f, err := os.Open(*counters)
			if err != nil {
				return errors.New("cannot open counter file")
			}
			defer f.Close()
			src = f
		}
		if err := r.correlate(src, &s); err != nil {
			return err
		}
	}
	switch {
	case s.synthetic:
		r.Finding, r.Check = "synthetic", "Use a live capture to investigate traffic."
	case s.registered == 0:
		r.Finding, r.Check = "no_driver_mrs", "Check PID, timing, MR caching and the selected NCCL network."
	case s.maxLife == 0:
		r.Finding, r.Check = "no_paired_window", "Capture initialization through teardown and inspect event loss."
	case *counters == "":
		r.Finding, r.Check = "registration_only", "Use same-worker tx_bytes and rx_bytes counters to check for activity during the longest MR."
	case r.Used == 0:
		r.Finding, r.Check = "no_usable_samples", "Check timestamps, counter cache and missing fields. A short MR can fall between samples."
	case r.Active > 0:
		r.Finding, r.Check = "port_activity_observed", "EFA bytes changed during the longest MR. Check NCCL selection, peer counters and other workloads on this worker."
	default:
		r.Finding, r.Check = "no_port_delta", "No TX or RX change in usable samples. Check sampling coverage, device selection and peer activity."
	}
	if r.InvalidDereg != 0 {
		r.Check += " Check for rank teardown before interpreting EINVAL returns."
	}
	if *asJSON {
		return json.NewEncoder(dst).Encode(r)
	}
	var b []byte
	b = fmt.Appendf(b, "mr_registered=%d mr_paired=%d mr_unpaired=%d mr_peak=%d mr_reg_span=%s mr_max=%s mr_reg_bytes=%s mr_dmabuf_bytes=%s mr_dereg_einval=%d\n", r.Registered, r.Paired, r.Unpaired, r.Peak, humanLife(time.Duration(r.Span)), humanLife(time.Duration(r.Max)), r.RegBytes, r.DMABytes, r.InvalidDereg)
	b = fmt.Appendf(b, "usable_port_windows=%d active_port_windows=%d excluded_rows=%d job_traffic=%s\n  %s  %s\n", r.Used, r.Active, r.Excluded, r.JobTraffic, r.Finding, r.Check)
	_, err := dst.Write(b)
	return err
}
