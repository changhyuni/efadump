// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"fmt"
	"io"
	"time"

	"efadump/internal/trace"
)

type mrKey struct {
	pid       uint32
	tag       string
	synthetic bool
}

type mrStats struct {
	active                                                                       map[mrKey]time.Time
	registered, closed, unmatched, untagged, unpaired, ambiguous, overflow, peak uint64
	maxLife                                                                      time.Duration
}

func (o *output) endSection() {
	if s := o.regions; s != nil {
		s.unpaired += uint64(len(s.active))
		clear(s.active)
	}
}

// Account for successful driver returns before display filters. Provider MR
// calls may be cache hits and must not be counted as driver registrations.
func (s *mrStats) observe(e trace.Event) {
	if e.Source != "driver" || e.Status != "ok" || (e.RC != nil && *e.RC != 0) {
		return
	}
	key := mrKey{e.PID, e.MR, e.Synthetic}
	switch e.Op {
	case "MR_REG", "MR_DMABUF":
		s.registered++
		if e.MR == "" {
			s.untagged++
			return
		}
		if s.active == nil {
			s.active = make(map[mrKey]time.Time)
		}
		if _, ok := s.active[key]; ok {
			s.ambiguous++
			s.active[key] = time.Time{}
			return
		}
		if len(s.active) >= 65536 {
			s.overflow++
			return
		}
		s.active[key] = e.At
		if n := uint64(len(s.active)); n > s.peak {
			s.peak = n
		}
	case "MR_DEREG":
		start, ok := s.active[key]
		if !ok {
			s.unmatched++
			return
		}
		delete(s.active, key)
		if start.IsZero() || e.At.Before(start) {
			s.ambiguous++
			return
		}
		s.closed++
		if d := e.At.Sub(start); d > s.maxLife {
			s.maxLife = d
		}
	}
}

func (s *mrStats) report(w io.Writer) {
	fmt.Fprintf(w, "mr_registered=%d mr_paired=%d mr_unpaired=%d mr_unmatched_close=%d mr_untagged=%d mr_ambiguous=%d mr_overflow=%d mr_peak=%d mr_max_ns=%d\n",
		s.registered, s.closed, s.unpaired+uint64(len(s.active)), s.unmatched, s.untagged, s.ambiguous, s.overflow, s.peak, s.maxLife.Nanoseconds())
}
