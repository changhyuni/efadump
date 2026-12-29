// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/changhyuni/efadump/internal/trace"
)

type output struct {
	capture                                               interface{ event(trace.Event) error }
	rotate                                                *rotation
	regions                                               *mrStats
	dst                                                   io.Writer
	filter                                                predicate
	json, errorsOnly, countOnly, tee, number, quiet, nano bool
	linkHeader, lengths, dumpHeader                       bool
	skip, skipped, sample, printed                        uint64
	dump                                                  string
	verbose, ts                                           int
	first, previous                                       time.Time
	min, limit, seen, shown, retries, failed, partial     uint64
}

func (o *output) emit(e trace.Event) error {
	return o.emitRecord(e, 0)
}

// Readers supply the validated record length, never the raw input bytes.
func (o *output) emitRecord(e trace.Event, recordLen uint32) error {
	if o.regions != nil {
		o.regions.observe(e)
	}
	o.seen++
	failed := e.Status == "error" || e.Status == "retry"
	if e.Status == "error" {
		o.failed++
	}
	if e.Status == "retry" {
		o.retries++
	}
	if e.Incomplete {
		o.partial++
	}
	if !failed && (o.errorsOnly || (o.min > 0 && (e.Bytes == nil || *e.Bytes < o.min))) {
		return nil
	}
	if o.filter != nil && !o.filter(e) {
		return nil
	}
	if o.skipped < o.skip {
		o.skipped++
		return nil
	}
	if o.capture != nil {
		if err := o.capture.event(e); err != nil {
			return err
		}
	}
	o.shown++
	// Preserve the original match ordinal across skips, sampling and files.
	if !o.countOnly && (o.capture == nil || o.tee) && (o.sample == 0 || (o.skipped+o.shown)%o.sample == 0) {
		if o.json {
			if err := json.NewEncoder(o.dst).Encode(e); err != nil {
				return err
			}
		} else if err := o.printEvent(e, recordLen); err != nil {
			return err
		}
		o.printed++
	}
	if o.limit > 0 && o.shown >= o.limit {
		return errLimit
	}
	return nil
}

func (o *output) printEvent(e trace.Event, recordLen uint32) error {
	b := "?"
	if e.Bytes != nil {
		b = fmt.Sprint(*e.Bytes)
	}
	pid := fmt.Sprint(e.PID)
	if e.TID != 0 {
		pid += fmt.Sprintf("/%d", e.TID)
	}
	ts := o.timestamp(e)
	row := fmt.Sprintf("%-6s %-10s %-11s %-10s %9s B  %s", e.Source, e.Provider, pid, e.Op, b, e.Status)
	if o.quiet {
		row = fmt.Sprintf("%d %s %sB %s", e.PID, e.Op, b, e.Status)
	}
	var pdu []byte
	if o.dumpHeader || (o.lengths && recordLen == 0) {
		var err error
		pdu, _, err = eventPDU(e)
		if err != nil {
			return err
		}
		if recordLen == 0 {
			recordLen = uint32(len(pdu))
		}
	}
	if o.linkHeader {
		row = "WIRESHARK_UPPER_PDU (252) " + row
	}
	if o.lengths {
		// Truncated input is rejected by both readers.
		row = fmt.Sprintf("caplen %d len %d %s", recordLen, recordLen, row)
	}
	if ts != "" {
		row = ts + " " + row
	}
	if e.Synthetic {
		row = "DEMO " + row
	}
	if o.number {
		row = fmt.Sprintf("%6d  %s", o.skipped+o.shown, row)
	}
	if !o.quiet {
		if e.RC != nil && *e.RC != 0 {
			row += fmt.Sprintf(" rc=%d", *e.RC)
		}
		if e.CallNS != nil {
			row += fmt.Sprintf(" call=%.2fus", float64(*e.CallNS)/1e3)
		}
		if e.Remote != "" {
			row += " remote=" + e.Remote
		}
		if e.HMEM != "" {
			row += " hmem=" + e.HMEM
		}
		if e.DMABuf {
			row += " dmabuf"
		}
		if e.MR != "" {
			row += " mr=" + e.MR
		}
		if e.CQErr != 0 {
			row += fmt.Sprintf(" cq_err=%d", e.CQErr)
		}
		if e.ProvErr != 0 {
			row += fmt.Sprintf(" prov_errno=%d", e.ProvErr)
			if name, check := e.CompletionHint(); name != "" {
				row += " (" + name + ")"
				if o.verbose > 0 {
					row += " [" + check + "]"
				}
			}
		}
		if e.Incomplete {
			row += " incomplete"
		}
		if o.verbose >= 1 {
			row += fmt.Sprintf(" time_ns=%d", e.At.UnixNano())
			if e.RC != nil && *e.RC == 0 {
				row += " rc=0"
			}
		}
		if o.verbose >= 2 {
			row += fmt.Sprintf(" synthetic=%t incomplete=%t dmabuf=%t", e.Synthetic, e.Incomplete, e.DMABuf)
			if e.CallNS != nil {
				row += fmt.Sprintf(" call_ns=%d", *e.CallNS)
			}
		}
		if o.verbose >= 3 {
			row += " schema=" + captureFormat
		}
	}
	if _, err := fmt.Fprintln(o.dst, row); err != nil {
		return err
	}
	if o.dump != "" {
		return o.dumpEvent(e, pdu)
	}
	return nil
}

func (o *output) summarize(dst io.Writer) {
	if o.regions != nil {
		o.regions.report(dst)
	}
	fmt.Fprintf(dst, "events=%d shown=%d retry=%d errors=%d incomplete=%d", o.seen, o.shown, o.retries, o.failed, o.partial)
	if o.skip > 0 {
		fmt.Fprintf(dst, " skipped=%d", o.skipped)
	}
	if o.sample > 0 {
		fmt.Fprintf(dst, " printed=%d", o.printed)
	}
	fmt.Fprintln(dst)
}
