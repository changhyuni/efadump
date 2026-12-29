// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/changhyuni/efadump/internal/trace"
)

// Compile a bounded, metadata-only expression once, before opening any capture.
type predicate func(trace.Event) bool

// Direction describes the data requested by the local call, even on retry.
// MR access flags and CQ entries cannot establish a data direction.
func dataDirection(op string) string {
	switch op {
	case "READ", "RECV", "TRECV":
		return "in"
	case "WRITE", "SEND", "TSEND":
		return "out"
	}
	return ""
}

// Apply the same restriction to the live probe set and to delivered events.
func withDirection(f predicate, direction string) predicate {
	if direction == "inout" {
		return f
	}
	return func(e trace.Event) bool {
		return dataDirection(e.Op) == direction && (f == nil || f(e))
	}
}

type projection uint8

const (
	fullEvent projection = iota
	processOnly
	probeOnly
)

type parser struct {
	words   []string
	project projection
	negated bool
}

var lexeme = regexp.MustCompile(">=|<=|==|!=|&&|\\|\\||[()=<>!]|[^()=<>!&|\\s]+|[&|]")

func compileFilter(s string) (predicate, error) {
	return projectFilter(s, fullEvent)
}

// Use the same grammar for event filtering, PID-scoped MR accounting and
// probe selection. A partial filter may keep extra records but may never
// exclude a possible match just because some event fields are unknown.
func projectFilter(s string, project projection) (predicate, error) {
	if len(s) > 65536 {
		return nil, errors.New("filter exceeds 64 KiB")
	}
	words := lexeme.FindAllString(strings.ToLower(s), 257)
	if len(words) == 0 {
		return nil, nil
	}
	if len(words) > 256 {
		return nil, errors.New("filter exceeds 256 tokens")
	}
	p := parser{words: words, project: project}
	f, err := p.or()
	if err == nil && p.peek() != "" {
		err = fmt.Errorf("unexpected filter token %q", p.peek())
	}
	return f, err
}

func (p *parser) peek() string {
	if len(p.words) == 0 {
		return ""
	}
	return p.words[0]
}

func (p *parser) take() string {
	v := p.peek()
	if v != "" {
		p.words = p.words[1:]
	}
	return v
}

func (p *parser) or() (predicate, error) {
	left, err := p.and()
	for err == nil && (p.peek() == "or" || p.peek() == "||") {
		p.take()
		var right predicate
		right, err = p.and()
		a := left
		left = func(e trace.Event) bool { return a(e) || right(e) }
	}
	return left, err
}

func (p *parser) and() (predicate, error) {
	left, err := p.unary()
	for err == nil {
		switch p.peek() {
		case "", ")", "or", "||":
			return left, nil
		case "and", "&&":
			p.take()
		}
		right, x := p.unary()
		if x != nil {
			return nil, x
		}
		a := left
		left = func(e trace.Event) bool { return a(e) && right(e) }
	}
	return left, err
}

func (p *parser) unary() (predicate, error) {
	key := p.take()
	switch key {
	case "":
		return nil, errors.New("missing filter operand")
	case "!", "not":
		p.negated = !p.negated
		f, err := p.unary()
		p.negated = !p.negated
		if err != nil {
			return nil, err
		}
		return func(e trace.Event) bool { return !f(e) }, nil
	case "(":
		f, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.take() != ")" {
			return nil, errors.New("unclosed filter group")
		}
		return f, nil
	}

	// Under an odd number of negations an unknown atom must be false
	// to keep its negation possible. This also handles nested AND/OR.
	knownProbe := key == "source" || key == "op" || key == "driver" || key == "ofi" || key == "hook" ||
		key == "inbound" || key == "outbound" || trace.KnownOp(strings.ToUpper(key))
	if key == "mr" && (isComparison(p.peek()) || tagPattern.MatchString(p.peek())) ||
		key == "cq_err" && (isComparison(p.peek()) || startsNumber(p.peek())) {
		knownProbe = false // Tag and error-code comparisons need event metadata.
	}
	f, err := p.atom(key)
	if err == nil && (p.project == processOnly && key != "pid" || p.project == probeOnly && !knownProbe) {
		pass := !p.negated
		return func(trace.Event) bool { return pass }, nil
	}
	return f, err
}

func (p *parser) atom(key string) (predicate, error) {
	switch key {
	case "inbound", "outbound":
		return withDirection(nil, strings.TrimSuffix(key, "bound")), nil
	case "host", "port", "net", "src", "dst", "ip", "ip6", "tcp", "udp", "ether":
		return nil, fmt.Errorf("%q is a packet filter, use event fields such as pid, op, bytes or inbound/outbound", key)
	case "dmabuf":
		return func(e trace.Event) bool { return e.DMABuf }, nil
	case "incomplete":
		return func(e trace.Event) bool { return e.Incomplete }, nil
	case "synthetic":
		return func(e trace.Event) bool { return e.Synthetic }, nil
	case "mr":
		if !isComparison(p.peek()) && !tagPattern.MatchString(p.peek()) {
			return func(e trace.Event) bool { return strings.HasPrefix(e.Op, "MR") }, nil
		}
		key = "tag"
	case "retry", "error", "ok", "accepted", "completion":
		return func(e trace.Event) bool { return e.Status == key }, nil
	case "driver", "ofi", "hook":
		return func(e trace.Event) bool { return e.Source == key }, nil
	}
	// Keep the original bare cq_err operation shorthand.
	if key == "cq_err" && (isComparison(p.peek()) || startsNumber(p.peek())) {
		op := "="
		if isComparison(p.peek()) {
			op = p.take()
		}
		return numeric(key, op, p.take())
	}
	if trace.KnownOp(strings.ToUpper(key)) {
		v := strings.ToUpper(key)
		return func(e trace.Event) bool { return e.Op == v }, nil
	}
	op := "="
	if isComparison(p.peek()) {
		op = p.take()
	}
	if key == "greater" || key == "less" {
		if op != "=" {
			return nil, errors.New("use greater N or less N")
		}
		if key == "greater" {
			op = ">="
		} else {
			op = "<="
		}
		key = "bytes"
	}
	v := p.take()
	switch key {
	case "pid", "tid", "len", "bytes", "size", "rc", "prov_errno", "call_ns", "call":
		return numeric(key, op, v)
	case "op", "provider", "source", "status", "hmem", "remote", "tag":
		return textField(key, op, v)
	}
	return nil, fmt.Errorf("unknown event filter %q", key)
}

func startsNumber(s string) bool {
	return len(s) > 0 && (s[0] == '-' || s[0] == '+' || s[0] >= '0' && s[0] <= '9')
}

func isComparison(op string) bool {
	switch op {
	case "=", "==", "!=", ">", ">=", "<", "<=":
		return true
	}
	return false
}

func compare(n int, op string) bool {
	switch op {
	case "=", "==":
		return n == 0
	case "!=":
		return n != 0
	case ">":
		return n > 0
	case ">=":
		return n >= 0
	case "<":
		return n < 0
	case "<=":
		return n <= 0
	}
	return false
}

// Numeric fields remain integers. Missing values never satisfy a comparison.
func numeric(key, op, v string) (predicate, error) {
	bad := fmt.Errorf("invalid %s value %q", key, v)
	if key == "rc" || key == "cq_err" || key == "prov_errno" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil {
			return nil, bad
		}
		return func(e trace.Event) bool {
			if key == "rc" {
				return e.RC != nil && compare(cmp.Compare(*e.RC, int32(n)), op)
			}
			// efadump/1 omits zero-valued CQ fields.
			code := e.CQErr
			if key == "prov_errno" {
				code = e.ProvErr
			}
			return e.Op == "CQ_ERR" && code != 0 && compare(cmp.Compare(code, int32(n)), op)
		}, nil
	}
	var n uint64
	var err error
	switch key {
	case "bytes", "len", "size":
		n, err = quantity(v, 1)
	case "pid", "tid":
		n, err = strconv.ParseUint(v, 10, 31)
	case "call", "call_ns":
		n, err = strconv.ParseUint(v, 10, 64)
		if err != nil {
			var t time.Duration
			t, err = time.ParseDuration(v)
			if t < 0 {
				return nil, bad
			}
			n = uint64(t)
		}
	}
	if err != nil {
		return nil, bad
	}
	return func(e trace.Event) bool {
		switch key {
		case "pid":
			return compare(cmp.Compare(uint64(e.PID), n), op)
		case "tid":
			return e.TID != 0 && compare(cmp.Compare(uint64(e.TID), n), op)
		case "bytes", "len", "size":
			return e.Bytes != nil && compare(cmp.Compare(*e.Bytes, n), op)
		default:
			return e.CallNS != nil && compare(cmp.Compare(*e.CallNS, n), op)
		}
	}, nil
}

func quantity(v string, unit uint64) (uint64, error) {
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	num, err := strconv.ParseUint(v[:i], 10, 64)
	if err != nil {
		return 0, err
	}
	switch strings.ToLower(v[i:]) {
	case "":
	case "b":
		unit = 1
	case "k", "kb":
		unit = 1000
	case "m", "mb":
		unit = 1000000
	case "g", "gb":
		unit = 1000000000
	case "kib":
		unit = 1 << 10
	case "mib":
		unit = 1 << 20
	case "gib":
		unit = 1 << 30
	default:
		return 0, errors.New("unknown size unit")
	}
	if num > math.MaxUint64/unit {
		return 0, errors.New("size overflow")
	}
	return num * unit, nil
}

func textField(key, op, v string) (predicate, error) {
	if op != "=" && op != "==" && op != "!=" {
		return nil, fmt.Errorf("use = or != for %s", key)
	}
	var get func(trace.Event) string
	var ok bool
	switch key {
	case "op":
		v = strings.ToUpper(v)
		ok = trace.KnownOp(v)
		get = func(e trace.Event) string { return e.Op }
	case "status":
		ok = validStatus(v)
		get = func(e trace.Event) string { return e.Status }
	case "provider":
		ok = validProvider[v]
		get = func(e trace.Event) string { return e.Provider }
	case "source":
		ok = validSource(v)
		get = func(e trace.Event) string { return e.Source }
	case "remote":
		if v != "none" {
			v = strings.ToUpper(v)
		}
		ok = validRemote(v)
		get = func(e trace.Event) string { return e.Remote }
	case "tag":
		ok = tagPattern.MatchString(v)
		get = func(e trace.Event) string { return e.MR }
	case "hmem":
		if v != "unknown" {
			v = strings.ToUpper(v)
		}
		ok = validHMEM(v)
		get = func(e trace.Event) string { return e.HMEM }
	}
	if !ok || v == "" {
		var values string
		switch key {
		case "op":
			values = strings.ToLower(strings.Join(trace.Operations(), ", "))
		case "provider":
			values = strings.Join(slices.Sorted(maps.Keys(validProvider)), ", ")
		case "status":
			values = "ok, retry, accepted, completion, error"
		case "source":
			values = "driver, ofi, hook"
		case "remote":
			values = "R, W, RW, none"
		case "hmem":
			values = strings.Join(trace.MemoryInterfaces(), ", ")
		case "tag":
			values = "a capture-local tag such as m18e70"
		}
		return nil, fmt.Errorf("invalid %s value %q (expected %s)", key, v, values)
	}
	return func(e trace.Event) bool { value := get(e); return value != "" && (value == v) != (op == "!=") }, nil
}

func validSource(s string) bool { return s == "driver" || s == "ofi" || s == "hook" }
func validStatus(s string) bool {
	return slices.Contains([]string{"ok", "retry", "accepted", "completion", "error"}, s)
}

func validRemote(s string) bool { return s == "" || s == "R" || s == "W" || s == "RW" || s == "none" }
func validHMEM(s string) bool   { return s == "" || s == "unknown" || trace.KnownHMEM(s) }
