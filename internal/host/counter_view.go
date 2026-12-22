// SPDX-License-Identifier: BSD-2-Clause
package host

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

type counterView struct {
	fields             []string
	sum, nonzero, rate bool
}

func (v *counterView) selectFields(s string) error {
	for _, m := range strings.Split(s, ",") {
		m = strings.TrimSpace(m)
		if m == "" || slices.Contains(v.fields, m) {
			return errors.New("--fields requires distinct counter names")
		}
		v.fields = append(v.fields, m)
	}
	return nil
}

func (v counterView) validate(scope string) error {
	for _, m := range v.fields {
		if scope != "device" && slices.Contains(portMetrics, m) || scope != "port" && slices.Contains(deviceMetrics, m) {
			continue
		}
		return fmt.Errorf("unknown %s counter %q, check efadump devices --json", scope, m)
	}
	return nil
}

func (v counterView) selected(scope string) []string {
	if len(v.fields) == 0 {
		return counterNames(scope)
	}
	var names []string
	for _, m := range v.fields {
		if slices.Contains(counterNames(scope), m) {
			names = append(names, m)
		}
	}
	return names
}

// Sum each measured rate, never divide the combined bytes by a nominal
// sampling interval. A field with partial coverage cannot produce a total.
func (v counterView) combine(rows []counterRow, names []string) (counterRow, error) {
	r := rows[0]
	if v.sum {
		r = counterRow{Scope: r.Scope, Device: "all", Port: r.Port, Devices: len(rows), MinWindow: r.WindowNS}
	}
	for _, s := range rows {
		if s.WindowNS <= 0 {
			return r, errors.New("counter observation window must be positive")
		}
		if v.sum {
			if s.At.After(r.At) {
				r.At = s.At
			}
			r.MinWindow = min(r.MinWindow, s.WindowNS)
			r.MaxWindow = max(r.MaxWindow, s.WindowNS)
			r.MayBeCached = r.MayBeCached || s.MayBeCached
		}
	}
	r.Delta = make(map[string]uint64)
	r.Reset, r.Missing = nil, nil
	if v.rate {
		r.GBPerSec = make(map[string]float64)
	}
	for _, m := range names {
		var total uint64
		var rate float64
		var reset, missing bool
		count := 0
		for _, s := range rows {
			reset = reset || slices.Contains(s.Reset, m)
			missing = missing || slices.Contains(s.Missing, m)
			n, ok := s.Delta[m]
			if !ok {
				continue
			}
			count++
			if total > math.MaxUint64-n {
				return r, fmt.Errorf("counter total overflows for %s", m)
			}
			total += n
			if v.rate && strings.HasSuffix(m, "_bytes") {
				rate += float64(n) / float64(s.WindowNS)
			}
		}
		if reset {
			r.Reset = append(r.Reset, m)
		}
		if missing || (!reset && count != len(rows) && (count > 0 || len(v.fields) > 0)) {
			r.Missing = append(r.Missing, m)
		}
		if count != len(rows) || reset || missing || v.nonzero && total == 0 {
			continue
		}
		r.Delta[m] = total
		if v.rate && strings.HasSuffix(m, "_bytes") {
			r.GBPerSec[m] = rate
		}
	}
	return r, nil
}

func (v counterView) present(rows []counterRow) ([]counterRow, error) {
	if !v.sum && !v.nonzero && !v.rate && len(v.fields) == 0 {
		return rows, nil
	}
	var out []counterRow
	add := func(group []counterRow) error {
		if len(group) == 0 {
			return nil
		}
		names := v.selected(group[0].Scope)
		if len(names) == 0 {
			return nil
		}
		r, err := v.combine(group, names)
		if err != nil {
			return err
		}
		if v.nonzero && len(r.Delta) == 0 && len(r.Reset) == 0 && len(r.Missing) == 0 {
			return nil
		}
		out = append(out, r)
		return nil
	}
	if v.sum {
		for _, scope := range []string{"port", "device"} {
			var group []counterRow
			for _, r := range rows {
				if r.Scope == scope {
					group = append(group, r)
				}
			}
			if err := add(group); err != nil {
				return nil, err
			}
		}
	} else {
		for i := range rows {
			if err := add(rows[i : i+1]); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}
