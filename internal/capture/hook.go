// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/changhyuni/efadump/internal/trace"
)

// Parse only libfabric's standard trace hook format. Ignore all unrecognized
// fields and unrelated stderr, even on failure. No log fragments in errors.
var hookLine = regexp.MustCompile(`^libfabric:([0-9]+):([0-9]+):[^:]*:([a-zA-Z0-9_+;-]+):[a-z_]+:trace_([a-z_]+)\(\):[0-9]+<trace> (.*)$`)
var hookLen = regexp.MustCompile(`(?:^|[[:space:]])len ([0-9]+)(?:[[:space:]]|$)`)
var hookFlags = regexp.MustCompile(`(?:^|[[:space:]])flags 0x([0-9a-fA-F]+)(?:[[:space:],]|$)`)
var errFields = regexp.MustCompile(`\berr (-?[0-9]+) .*?prov_errno (-?[0-9]+)\b`)
var validProvider = map[string]bool{"efa": true, "efa-direct": true, "sockets": true, "tcp": true, "tcp;ofi_rxm": true, "shm": true}
var hookOps = map[string]string{
	"mr_reg": "MR", "mr_regv": "MR", "mr_regattr": "MR",
	"read": "READ", "readv": "READ", "readmsg": "READ",
	"write": "WRITE", "writev": "WRITE", "writemsg": "WRITE", "writedata": "WRITE", "inject_write": "WRITE", "inject_writedata": "WRITE",
	"send": "SEND", "sendv": "SEND", "senddata": "SEND", "sendmsg": "SEND", "inject": "SEND", "injectdata": "SEND",
	"tsend": "TSEND", "tsendv": "TSEND", "tsenddata": "TSEND", "tsendmsg": "TSEND", "tinject": "TSEND", "tinjectdata": "TSEND",
	"recv": "RECV", "recvv": "RECV", "recvmsg": "RECV", "trecv": "TRECV", "trecvv": "TRECV", "trecvmsg": "TRECV",
	"cq_read": "CQ", "cq_readfrom": "CQ", "cq_sread": "CQ", "cq_sreadfrom": "CQ", "cq_readerr": "CQ_ERR",
}

func parseLine(s, provider string, pid uint32) (trace.Event, bool) {
	m := hookLine.FindStringSubmatch(s)
	if m == nil || m[3] != provider || !validProvider[m[3]] {
		return trace.Event{}, false
	}
	op, ok := hookOps[m[4]]
	if !ok {
		return trace.Event{}, false
	}
	p, err := strconv.ParseUint(m[1], 10, 31)
	if err != nil || p == 0 || (pid > 0 && pid != uint32(p)) {
		return trace.Event{}, false
	}
	sec, err := strconv.ParseInt(m[2], 10, 64)
	if err != nil || sec > 9223372036 {
		return trace.Event{}, false
	}
	e := trace.Event{At: time.Unix(sec, 0).UTC(), Source: "hook", Provider: m[3], PID: uint32(p), Op: op, Status: "accepted"}
	switch op {
	case "MR":
		e.Status = "ok"
		if m[4] == "mr_regattr" {
			if f := hookFlags.FindStringSubmatch(m[5]); f != nil {
				flags, err := strconv.ParseUint(f[1], 16, 64)
				if err != nil {
					return trace.Event{}, false
				}
				// The trace hook may interpret dmabuf as iovec. Discard that length.
				if flags&(1<<40) != 0 {
					e.DMABuf = true
					e.Incomplete = true
					return e, true
				}
			} else {
				e.Incomplete = true
				return e, true
			}
		}
	case "CQ":
		e.Status = "completion"
	case "CQ_ERR":
		e.Status = "error"
		if a := errFields.FindStringSubmatch(m[5]); a != nil {
			x, ex := strconv.ParseInt(a[1], 10, 32)
			y, ey := strconv.ParseInt(a[2], 10, 32)
			if ex == nil && ey == nil {
				e.CQErr = int32(x)
				e.ProvErr = int32(y)
			}
		}
	}
	if a := hookLen.FindStringSubmatch(m[5]); a != nil {
		if n, err := strconv.ParseUint(a[1], 10, 64); err == nil {
			e.Bytes = &n
		}
	}
	if e.Bytes == nil && !strings.HasPrefix(e.Op, "CQ") {
		e.Incomplete = true
	}
	return e, true
}

func hook(in io.Reader, o *output, provider string, pid uint32) error {
	if !validProvider[provider] {
		return errors.New("unsupported provider filter")
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var mr *trace.Event
	lines := 0
	flush := func() error {
		if mr == nil {
			return nil
		}
		v := *mr
		mr = nil
		return o.emit(v)
	}
	for scanner.Scan() {
		s := scanner.Text()
		if mr != nil {
			t := strings.TrimSpace(s)
			if lines < 24 && (t == "fi_mr_attr:" || strings.HasPrefix(s, " ") || strings.HasPrefix(s, "\t")) {
				lines++
				switch {
				case strings.HasPrefix(t, "access: [") && strings.HasSuffix(t, "]"):
					mr.Remote = trace.Permission(strings.Contains(t, "FI_REMOTE_READ"), strings.Contains(t, "FI_REMOTE_WRITE"))
				case strings.HasPrefix(t, "iface: "):
					if x, ok := strings.CutPrefix(t, "iface: FI_HMEM_"); ok && trace.KnownHMEM(x) {
						mr.HMEM = x
					}
					if err := flush(); err != nil {
						return err
					}
				}
				continue
			}
			if err := flush(); err != nil {
				return err
			}
		}
		e, ok := parseLine(s, provider, pid)
		if !ok {
			continue
		}
		if e.Op == "MR" {
			mr = &e
			lines = 0
			continue
		}
		if err := o.emit(e); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return errors.New("hook input failed or a line exceeded 1 MiB")
	}
	if err := flush(); err != nil {
		return err
	}
	if o.seen == 0 {
		return errors.New("no matching FI_HOOK trace rows, check provider, PID, FI_LOG_LEVEL and hook support")
	}
	return nil
}
