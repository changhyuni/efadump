// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const ncclUsage = "Usage: efadump explain nccl [--json] < job.log\n"

// NCCL's bracketed CUDA device is local to the process. Never use it as a
// global rank or combine evidence across hosts with a shared local device.
var (
	ncclInitPrefix = regexp.MustCompile(`^(?:\[rank [0-9]+\] )?ncclcomm(?:initrank(?:config|scalable)?|initall|split|shrink|grow) comm `)
	ncclPrefix     = regexp.MustCompile(`(?:^|\s)(\S{1,255}:[0-9]{1,10}):[0-9]{1,10}\s+\[(-?[0-9]{1,5})\](?:\s|$)`)
	ncclProvider   = regexp.MustCompile(`^net/ofi selected provider is ([a-z0-9_;+-]+)(?:, fabric is ([a-z0-9_-]+))?(?: \(found ([0-9]{1,6}) nics?\))?\.?$`)
	ncclNetwork    = regexp.MustCompile(`^using network ([a-z0-9_-]+)(?:/v[0-9]+)?$`)
	ncclGDR        = regexp.MustCompile(`\bvia net/libfabric/\S*/gdrdma\b`)
	ncclConnect    = regexp.MustCompile(`^(?:\[service thread\] error encountered progressing operation=connect(?:,|$)|\[proxy service [0-9]+\] failed to execute operation connect(?: |$))`)
)

type ncclReport struct {
	Stream          int    `json:"stream"`
	Attempt         int    `json:"attempt"`
	Network         string `json:"network"`
	Provider        string `json:"provider"`
	Fabric          string `json:"fabric"`
	NICs            *int   `json:"nics,omitempty"`
	Initialization  string `json:"initialization"`
	GDRDMA          bool   `json:"gdrdma_observed"`
	GDA             bool   `json:"gda_context_observed"`
	ConnectError    bool   `json:"connect_error,omitempty"`
	CompletionError bool   `json:"ofi_completion_error,omitempty"`
	AfterInit       bool   `json:"error_after_init,omitempty"`
	GroupWarning    bool   `json:"security_group_warning,omitempty"`
	Finding         string `json:"finding"`
	Check           string `json:"check"`

	pluginStart, commStart, topology, conflict bool
}

func (r *ncclReport) record(dst *string, value string) {
	if *dst != "unknown" && *dst != value {
		r.conflict = true
		*dst = "conflicting"
		return
	}
	*dst = value
}

// Only fixed output enums, flags and bounded device counts leave the parser.
func (r *ncclReport) observe(msg string, warn bool) {
	switch {
	case warn && strings.HasPrefix(msg, "net/ofi ") && (strings.Contains(msg, "invalid topo group size") || strings.Contains(msg, "unexpected topo group size")):
		r.topology = true
		r.record(&r.Initialization, "failed")
	case warn && (strings.HasPrefix(msg, "net/ofi caught exception in plugin init") || strings.HasPrefix(msg, "net/ofi initializing plugin failed")):
		r.record(&r.Initialization, "failed")
	case warn:
		switch {
		case ncclConnect.MatchString(msg):
			r.ConnectError = true
		case strings.HasPrefix(msg, "net/ofi operation with null context completed with error"),
			ofiRequestError(msg):
			r.CompletionError = true
		default:
			return
		}
		r.AfterInit = r.AfterInit || r.Initialization == "complete"
	case strings.HasPrefix(msg, "comm ") && strings.Contains(msg, "- init complete"):
		r.record(&r.Initialization, "complete")
	case strings.HasPrefix(msg, "using network "):
		m := ncclNetwork.FindStringSubmatch(msg)
		if m == nil {
			return
		}
		network := m[1]
		switch network {
		case "libfabric", "socket", "ib":
		default:
			network = "other"
		}
		r.record(&r.Network, network)
	case strings.HasPrefix(msg, "net/ofi selected provider is "):
		m := ncclProvider.FindStringSubmatch(msg)
		if m == nil {
			return
		}
		provider := m[1]
		if provider != "efa" {
			provider = "other"
		}
		r.record(&r.Provider, provider)
		if fabric := m[2]; fabric != "" {
			if fabric != "efa" && fabric != "efa-direct" {
				fabric = "other"
			}
			r.record(&r.Fabric, fabric)
		}
		if m[3] != "" {
			n, _ := strconv.Atoi(m[3])
			if r.NICs != nil && *r.NICs != n {
				r.conflict = true
			}
			r.NICs = &n
		}
	case strings.HasPrefix(msg, "net/ofi gin gdaki: createcontext done"):
		r.GDA = true
	case ncclGDR.MatchString(msg):
		r.GDRDMA = true
	}
}

func (r *ncclReport) conclude() {
	switch {
	case r.conflict:
		r.Finding = "conflicting_evidence"
		r.Check = "Use one complete initialization attempt per process and device."
	case r.topology:
		r.Finding = "invalid_topology"
		r.Check = "Compare GPU and EFA device visibility, PCIe locality and plugin versions."
	case r.Initialization == "failed":
		r.Finding = "ofi_init_failed"
		r.Check = "Inspect plugin loading and the libfabric installation in the workload image."
	case r.Network == "socket":
		r.Finding = "socket_selected"
		r.Check = "If EFA was expected, check the network plugin and library paths inside the workload."
	case r.Provider == "efa" && (r.Network == "libfabric" || r.Network == "unknown") && r.GroupWarning:
		r.Finding = "efa_security_group_warning"
		r.Check = "The OFI plugin flagged a possible security group problem. Check inbound and outbound self rules with efadump explain security-groups."
	case r.Provider == "efa" && r.ConnectError && (r.Network == "libfabric" || r.Network == "unknown" && r.CompletionError):
		r.Finding = "efa_connect_failed"
		r.Check = "Check the peer process and both EFA security group directions with efadump explain security-groups. Retest across two workers."
	case r.Provider == "efa" && r.Network == "libfabric" && r.CompletionError:
		r.Finding = "efa_completion_error"
		r.Check = "Inspect provider completion errors, peer health and port counters. A completion error alone does not identify the cause."
	case r.Network == "libfabric" && r.Provider == "efa":
		r.Finding = "efa_selected"
		r.Check = "Confirm traffic with a two-worker transfer and independent port counters."
	case r.Network == "ib" || r.Network == "other" || r.Network == "libfabric" && r.Provider == "other":
		r.Finding = "other_transport"
		r.Check = "Check network and provider selection for this workload."
	default:
		r.Finding = "insufficient_evidence"
		r.Check = "Collect NCCL_DEBUG=INFO output for one full initialization, including INIT and NET."
	}
}

func ofiRequestError(msg string) bool {
	return strings.HasPrefix(msg, "net/ofi request ") && strings.Contains(msg, " completed with error: err:")
}

func (r *ncclReport) newAttempt(pluginStart, commStart bool, msg string) bool {
	// A later communicator may select its network before Init START.
	// Keep its evidence out of the previously completed attempt.
	if r.Initialization == "complete" && (ncclNetwork.MatchString(msg) || ncclProvider.MatchString(msg)) {
		return true
	}
	if !pluginStart && !commStart {
		return false
	}
	if r.Initialization != "unknown" || r.conflict {
		return true
	}
	// A communicator's first Init START can follow network selection.
	// Only a repeated start is an attempt boundary in that case.
	if commStart {
		return r.commStart
	}
	return r.pluginStart || r.Provider != "unknown" || r.Network != "unknown"
}

func ncclReports(in io.Reader) ([]*ncclReport, error) {
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 4096), 1<<20)
	active := map[string]*ncclReport{}
	var reports []*ncclReport
	// aws-ofi-nccl v1.21 emits an unprefixed, multiline banner after a
	// request error. Accept it only immediately after that exact warning.
	var pending *ncclReport
	var separators int
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if pending != nil {
			if separators < 2 && (line == "" || len(line) >= 8 && strings.Trim(line, "*") == "") {
				separators++
				continue
			}
			if strings.HasPrefix(line, "* This error indicates that the security group on either this instance or the peer instance") {
				pending.GroupWarning = true
			}
			pending = nil
		}
		prefix, body, ok := strings.Cut(line, "NCCL ")
		if !ok {
			continue
		}
		level, msg, ok := strings.Cut(body, " ")
		if !ok || (level != "INFO" && level != "WARN") {
			continue
		}
		msg = strings.ToLower(strings.TrimSpace(msg))
		info := level == "INFO"
		if info && (strings.HasSuffix(msg, "- init start") || strings.HasSuffix(msg, "- init complete")) {
			msg = ncclInitPrefix.ReplaceAllString(msg, "comm ")
		}
		key := ""
		if prefix != "" {
			m := ncclPrefix.FindStringSubmatch(prefix)
			if m == nil {
				continue
			}
			key = m[1] + "[" + m[2] + "]"
		}
		prev := active[key]
		// An explicit new initialization starts a fresh evidence window.
		pluginStart := info && strings.HasPrefix(msg, "net/ofi initializing aws-ofi-nccl")
		commStart := info && strings.HasPrefix(msg, "comm ") && strings.Contains(msg, "- init start")
		if prev == nil || (info && prev.newAttempt(pluginStart, commStart, msg)) {
			if len(reports) >= 1024 {
				return nil, errors.New("too many NCCL contexts, limit input to one job")
			}
			r := &ncclReport{Stream: len(active) + 1, Attempt: 1, Network: "unknown", Provider: "unknown", Fabric: "unknown", Initialization: "unknown"}
			if prev != nil {
				r.Stream = prev.Stream
				r.Attempt = prev.Attempt + 1
			}
			reports = append(reports, r)
			active[key] = r
		}
		r := active[key]
		r.pluginStart = r.pluginStart || pluginStart
		r.commStart = r.commStart || commStart
		r.observe(msg, level == "WARN")
		if level == "WARN" && ofiRequestError(msg) {
			pending, separators = r, 0
		}
	}
	if scan.Err() != nil {
		return nil, errors.New("NCCL input failed or a line exceeded 1 MiB")
	}
	if len(reports) == 0 {
		return nil, errors.New("no supported NCCL INFO or WARN lines, check the log format")
	}
	for _, r := range reports {
		r.conclude()
	}
	return reports, nil
}

func explainNCCL(args []string, in io.Reader, dst, log io.Writer) error {
	fs := flag.NewFlagSet("explain nccl", flag.ContinueOnError)
	fs.SetOutput(log)
	fs.Usage = func() { fmt.Fprint(log, ncclUsage) }
	asJSON := fs.Bool("json", false, "print one JSON object per attempt")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New(strings.TrimSpace(ncclUsage))
	}
	rows, err := ncclReports(in)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if *asJSON {
			err = json.NewEncoder(dst).Encode(r)
		} else {
			nics := "unknown"
			if r.NICs != nil {
				nics = strconv.Itoa(*r.NICs)
			}
			evidence := ""
			if r.ConnectError || r.CompletionError {
				evidence = fmt.Sprintf("  connect_error=%t ofi_completion_error=%t error_after_init=%t security_group_warning=%t\n",
					r.ConnectError, r.CompletionError, r.AfterInit, r.GroupWarning)
			}
			_, err = fmt.Fprintf(dst, "stream=%d attempt=%d network=%s provider=%s fabric=%s nics=%s init=%s\n  gdrdma_observed=%t gda_context_observed=%t\n%s  %s  %s\n",
				r.Stream, r.Attempt, r.Network, r.Provider, r.Fabric, nics, r.Initialization, r.GDRDMA, r.GDA, evidence, r.Finding, r.Check)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
