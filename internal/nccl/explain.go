// SPDX-License-Identifier: BSD-2-Clause
package nccl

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

const Usage = `Usage: efadump explain nccl [--expect-efa N] [--require-efa] [--expect-streams N] [--summary | --framework FILE] [--json] [--show-stream-key] < job.log
  Compare reported EFA NICs to a per-process minimum. Use --summary to count
  selections across attempts. Use --require-efa to fail after reporting any
  attempt with an unconfirmed EFA selection, a shortfall or a recognized error.
  Use --expect-streams N with --summary for logs collected by a single launcher.
  Use --show-stream-key with per-attempt JSON only. Avoid sharing host and PID data.
  Use --framework to check a trusted library for exported hwloc symbols.
`

// NCCL's bracketed CUDA device is local to the process. Never use it as a
// global rank or combine evidence across hosts with a shared local device.
var (
	ncclInitPrefix = regexp.MustCompile(`^(?:\[rank [0-9]+\] )?ncclcomm(?:initrank(?:config|scalable)?|initall|split|shrink|grow) comm `)
	mpiTag         = regexp.MustCompile(`\[[0-9]+,[0-9]+\]<(?:stdout|stderr|stddiag)>:`)
	ncclRail       = regexp.MustCompile(`^net/ofi unexpected number of remote (control )?rails for dev ([0-9]{1,6})\. expected ([0-9]{1,6}) but got ([0-9]{1,6})\.?$`)
	ncclPrefix     = regexp.MustCompile(`(?:^|\s)([a-zA-Z0-9_.-]{1,255}:[0-9]{1,10}):[0-9]{1,10}\s+\[(-?[0-9]{1,5})\](?:\s|$)`)
	ncclProvider   = regexp.MustCompile(`^net/ofi selected provider is ([a-z0-9_;+-]+)(?:, fabric is ([a-z0-9_-]+))?(?: \(found ([0-9]{1,6}) nics?\))?\.?$`)
	ncclNetwork    = regexp.MustCompile(`^using network (aws libfabric|[a-z0-9_-]+)(?:/v[0-9]+)?$`)
	ncclProtocol   = regexp.MustCompile(`^net/ofi using transport protocol (rdma|sendrecv)(?: \([^)]*\))?\.?$`)
	ncclGroupSize  = regexp.MustCompile(`^net/ofi unexpected topo group size of ([0-9]{1,6})(?: |$)`)
	ncclGDR        = regexp.MustCompile(`\bvia net/(?:aws )?libfabric/\S*/gdrdma\b`)
	ncclConnect    = regexp.MustCompile(`^(?:\[service thread\] error encountered progressing operation=connect(?:,|$)|\[proxy service [0-9]+\] failed to execute operation connect(?: |$))`)
)

// A retry is internal to one plugin initialization. A second fabric alone
// is conflicting evidence until the plugin and NCCL confirm the new path.
type retryStage uint8

const (
	noRetry retryStage = iota
	directTopologyError
	efaRetrySelected
	sendrecvSelected
)

type railMismatch struct {
	Kind     string `json:"kind"`
	Device   int    `json:"device"`
	Expected int    `json:"expected"`
	Observed int    `json:"observed"`
}

type report struct {
	JobFailure string        `json:"job_failure,omitempty"`
	StreamKey  string        `json:"stream_key,omitempty"`
	Rail       *railMismatch `json:"rail_mismatch,omitempty"`
	key        string
	Stream     int `json:"stream"`
	Attempt    int `json:"attempt"`
	transportEvidence
	Network         string        `json:"network"`
	Provider        string        `json:"provider"`
	Fabric          string        `json:"fabric"`
	NICs            *int          `json:"nics,omitempty"`
	Protocol        string        `json:"protocol,omitempty"`
	GroupSize       *int          `json:"topology_group_size,omitempty"`
	Fallback        bool          `json:"sendrecv_fallback,omitempty"`
	Expected        int           `json:"expected_efa,omitempty"`
	NICCheck        string        `json:"nic_check,omitempty"`
	Framework       *hwlocExports `json:"framework_exports,omitempty"`
	Initialization  string        `json:"initialization"`
	GDRDMA          bool          `json:"gdrdma_observed"`
	GDA             bool          `json:"gda_context_observed"`
	ConnectError    bool          `json:"connect_error,omitempty"`
	CompletionError bool          `json:"ofi_completion_error,omitempty"`
	AfterInit       bool          `json:"error_after_init,omitempty"`
	GroupWarning    bool          `json:"security_group_warning,omitempty"`
	Finding         string        `json:"finding"`
	Check           string        `json:"check"`

	pluginStart, commStart, topology, conflict, pluginFailed, netLog bool
	retry                                                            retryStage
}

func (r *report) record(dst *string, value string) {
	if *dst != "" && *dst != "unknown" && *dst != value {
		r.conflict = true
		*dst = "conflicting"
		return
	}
	*dst = value
}

// Only fixed output enums, flags and bounded device counts leave the parser.
func (r *report) observe(msg string, warn bool) {
	switch {
	case warn && strings.HasPrefix(msg, "net/ofi ") && (strings.Contains(msg, "invalid topo group size") || strings.Contains(msg, "unexpected topo group size")):
		r.topology = true
		if r.retry >= efaRetrySelected {
			r.conflict = true
		} else if r.Provider == "efa" && r.Fabric == "efa-direct" && r.Network == "unknown" {
			r.retry = directTopologyError
		}
		if m := ncclGroupSize.FindStringSubmatch(msg); m != nil {
			n, _ := strconv.Atoi(m[1])
			if r.GroupSize != nil && *r.GroupSize != n {
				r.conflict = true
			}
			r.GroupSize = &n
		}
		r.record(&r.Initialization, "failed")
	case warn:
		switch {
		case strings.HasPrefix(msg, "net/ofi unexpected number of remote "):
			m := ncclRail.FindStringSubmatch(msg)
			if m == nil || r.Rail != nil {
				return
			}
			d, _ := strconv.Atoi(m[2])
			want, _ := strconv.Atoi(m[3])
			got, _ := strconv.Atoi(m[4])
			if want == got {
				return
			}
			kind := "data"
			if m[1] != "" {
				kind = "control"
			}
			r.Rail = &railMismatch{Kind: kind, Device: d, Expected: want, Observed: got}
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
	case strings.HasPrefix(msg, "net/ofi using transport protocol "):
		if m := ncclProtocol.FindStringSubmatch(msg); m != nil {
			if r.retry >= efaRetrySelected {
				if m[1] == "sendrecv" {
					r.retry = sendrecvSelected
				} else {
					r.conflict = true
				}
				return
			}
			r.record(&r.Protocol, m[1])
		}
	case strings.HasPrefix(msg, "using network "):
		m := ncclNetwork.FindStringSubmatch(msg)
		if m == nil {
			return
		}
		network := m[1]
		switch network {
		case "aws libfabric":
			network = "libfabric"
		case "libfabric", "socket", "ib":
		default:
			network = "other"
		}
		r.record(&r.Network, network)
		// aws-ofi-nccl can retry inside a single plugin initialization.
		// Only accept the ordered EFA Direct -> topology error -> EFA ->
		// SENDRECV -> Libfabric sequence in one stream (issue #1134).
		if r.retry == sendrecvSelected && network == "libfabric" && !r.conflict && !r.pluginFailed {
			r.Fabric, r.Protocol, r.Initialization = "efa", "sendrecv", "unknown"
			r.Fallback, r.retry = true, noRetry
		} else if r.retry >= efaRetrySelected {
			r.conflict = true
		}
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
		if r.retry >= efaRetrySelected {
			r.conflict = true
		}
		if fabric := m[2]; fabric != "" {
			if fabric != "efa" && fabric != "efa-direct" {
				fabric = "other"
			}
			if r.retry == directTopologyError && r.Provider == "efa" && fabric == "efa" &&
				r.Network == "unknown" && !r.pluginFailed && r.Protocol != "sendrecv" {
				r.retry = efaRetrySelected
			} else {
				r.record(&r.Fabric, fabric)
			}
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

func (r *report) conclude() {
	// The external plugin and the NCCL communicator initialize separately.
	// An OFI failure can be followed by a successful Socket communicator.
	if r.pluginFailed && r.Initialization == "unknown" && r.Network == "unknown" && !r.SocketChannel {
		r.Initialization = "failed"
	}
	switch {
	case r.conflict || r.retry >= efaRetrySelected || r.SocketChannel && r.Network != "unknown" && r.Network != "socket":
		r.Finding = "conflicting_evidence"
		r.Check = "Use one complete initialization attempt per process and device."
	case r.topology && !r.Fallback:
		r.Finding = "invalid_topology"
		r.Check = "Compare GPU and EFA device visibility, PCIe locality and plugin versions."
		if r.Provider == "efa" && r.GroupSize != nil && *r.GroupSize == 0 {
			r.Check = "The RDMA plugin built an empty group. Compare PCI discovery and hwloc symbols in the workload with a known-good image."
		}
	case r.Network == "socket":
		r.Finding = "socket_selected"
		r.Check = r.transportCheck()
	case r.SocketChannel:
		r.Finding = "socket_channel"
		r.Check = "A channel used Socket. " + r.transportCheck()
	case r.Initialization == "failed" || r.pluginFailed || r.OFIFailure == "cq_open" && r.Network == "unknown":
		r.Finding = "ofi_init_failed"
		r.Check = r.transportCheck()
	case r.Provider == "efa" && (r.Network == "libfabric" || r.Network == "unknown") && r.GroupWarning:
		r.Finding = "efa_security_group_warning"
		r.Check = "The OFI plugin flagged a possible security group problem. Check inbound and outbound self rules with efadump explain security-groups."
	case r.Provider == "efa" && r.Rail != nil && (r.Network == "libfabric" || r.Network == "unknown"):
		r.Finding = "efa_rail_mismatch"
		r.Check = "Compare the local and remote OFI rail counts, NIC grouping, visible devices and plugin versions on both workers."
	case r.Provider == "efa" && r.ConnectError && (r.Network == "libfabric" || r.Network == "unknown" && r.CompletionError):
		r.Finding = "efa_connect_failed"
		r.Check = "Check the peer process and both EFA security group directions with efadump explain security-groups. Retest across two workers."
	case r.Provider == "efa" && r.Network == "libfabric" && r.CompletionError:
		r.Finding = "efa_completion_error"
		r.Check = "Inspect provider completion errors, peer health and port counters. A completion error alone does not identify the cause."
	case r.Fallback:
		r.Finding = "efa_sendrecv_fallback"
		r.Check = "EFA switched to SENDRECV after the RDMA topology error. Compare hwloc PCI discovery across images and retest the collective."
	case r.Network == "libfabric" && r.Provider == "efa":
		r.Finding = "efa_selected"
		r.Check = "Confirm traffic with a two-worker transfer and independent port counters."
	case r.Network == "ib" || r.Network == "other" || r.Network == "libfabric" && r.Provider == "other":
		r.Finding = "other_transport"
		r.Check = "Check network and provider selection for this workload."
	case r.Network == "unknown" && r.PluginDisabled:
		r.Finding = "insufficient_evidence"
		r.Check = r.transportCheck() + " Collect the INIT network selection line."
	case r.Network == "unknown" && (r.NetPlugin == "not_found" || r.NetPlugin == "unsupported" || r.NetPlugin == "load_error"):
		r.Finding = "net_plugin_" + r.NetPlugin
		r.Check = r.transportCheck() + " Collect the final Using network line."
	case r.Network == "unknown" && !r.commStart && r.Initialization == "unknown" && (r.netLog || r.SocketInterface):
		r.Finding = "insufficient_evidence"
		r.Check = "NET without an INIT network selection. Collect NCCL_DEBUG=INFO NCCL_DEBUG_SUBSYS=INIT,NET and look for Using network."
	case r.SocketInterface:
		r.Finding = "insufficient_evidence"
		r.Check = "Socket interfaces were enumerated. Collect the final Using network line or a channel route."
	default:
		r.Finding = "insufficient_evidence"
		r.Check = "Collect NCCL_DEBUG=INFO output for one full initialization, including INIT and NET."
	}
}

func ofiRequestError(msg string) bool {
	return strings.HasPrefix(msg, "net/ofi request ") && strings.Contains(msg, " completed with error: err:")
}

func (r *report) newAttempt(pluginStart, commStart bool, msg string) bool {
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

// Open MPI prefixes each output channel independently. A second tag can
// start another record on the same physical line. Keep the rank as a fallback
// only for bare NCCL messages, never as a substitute for a CUDA device ID.
func mpiLines(scan *bufio.Scanner) func(func(string, string) bool) {
	return func(yield func(string, string) bool) {
		for scan.Scan() {
			line, rank := scan.Text(), ""
			for {
				m := mpiTag.FindStringIndex(line)
				if m == nil {
					if !yield(strings.TrimSpace(line), rank) {
						return
					}
					break
				}
				if s := strings.TrimSpace(line[:m[0]]); s != "" && !yield(s, rank) {
					return
				}
				rank, _, _ = strings.Cut(line[m[0]:m[1]], "<")
				line = line[m[1]:]
			}
		}
	}
}

// An isolated thread can print affinity or debug messages under a different
// device index. Keep partial selections and failures, even without Init START.
func (r *report) evidence() bool {
	return r.Finding != "insufficient_evidence" || r.pluginStart || r.commStart ||
		r.Initialization != "unknown" || r.Provider != "unknown" || r.Network != "unknown" ||
		r.ConnectError || r.CompletionError || r.Rail != nil || r.OFIFailure != "" ||
		r.SocketForced || r.SocketChannel || r.Protocol != ""
}

// Launcher diagnostics describe the job as a whole, not a particular
// host:PID[device]. Never turn a launcher line into an extra NCCL stream.
const abortCheck = "MPI reported a failed job. Inspect the first rank exit, signal or MPI_ABORT event before retrying."

var (
	mpiPrefix       = regexp.MustCompile(`^(?:\[[^]\r\n]{1,96}\]\s*)?(?:mpirun|mpiexec|orterun|prterun)(?:\.openmpi)?(?:\s+|:\s*)`)
	mpiRankExit     = regexp.MustCompile(`^noticed that process rank [0-9]+ .*exited on signal [1-9][0-9]*\b`)
	mpiImproperExit = regexp.MustCompile(`^has exited due to process rank [0-9]+ .*exiting improperly\b`)
	mpiAbort        = regexp.MustCompile(`^(?:\[[^]\r\n]{1,96}\]\s*)?mpi_abort was invoked on rank [0-9]+\b`)
)

func launcherFailure(line string) bool {
	if len(line) > 4096 || strings.Contains(line, "NCCL ") {
		return false
	}
	line = strings.ToLower(line)
	if m := mpiPrefix.FindStringIndex(line); m != nil {
		msg := line[m[1]:]
		return mpiRankExit.MatchString(msg) || mpiImproperExit.MatchString(msg) ||
			strings.HasPrefix(msg, "detected that one or more processes exited with non-zero status") ||
			strings.HasPrefix(msg, "detected that at least one process exited with non-zero status") ||
			strings.HasPrefix(msg, "detected that one or more processes exited with non-zero exit code") ||
			strings.HasPrefix(msg, "detected that one or more processes exited abnormally") ||
			strings.HasPrefix(msg, "aborting job")
	}
	return mpiAbort.MatchString(line) ||
		strings.HasPrefix(line, "a non-zero exit code. per user-direction, the job has been aborted.") ||
		strings.HasPrefix(line, "primary job terminated normally, but ") && strings.Contains(line, "the job has been aborted")
}

func parseReports(in io.Reader) ([]*report, error) {
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 4096), 1<<20)
	active := map[string]*report{}
	var reports []*report
	// aws-ofi-nccl v1.21 emits an unprefixed, multiline banner after a
	// request error. Accept it only immediately after that exact warning.
	var aborted bool
	var pending *report
	var separators int
	for line, rank := range mpiLines(scan) {
		if launcherFailure(line) {
			aborted = true
		}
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
		key, process := rank, ""
		if strings.TrimSpace(prefix) != "" {
			m := ncclPrefix.FindStringSubmatch(prefix)
			if m == nil {
				continue
			}
			process = m[1]
			key = process + "[" + m[2] + "]"
		}
		prev := active[key]
		// An explicit new initialization starts a fresh evidence window.
		pluginStart := info && strings.HasPrefix(msg, "net/ofi initializing aws-ofi-nccl")
		commStart := info && strings.HasPrefix(msg, "comm ") && strings.Contains(msg, "- init start")
		event := pluginEvent(msg)
		setup := event != "" || info && (socketSetting.MatchString(msg) || disabledPlugin.MatchString(msg) || socketInterface.MatchString(msg))
		if prev == nil || (info && prev.newAttempt(pluginStart, commStart, msg)) || prev.Initialization == "complete" && setup {
			if len(reports) >= 1024 {
				return nil, errors.New("too many NCCL contexts, limit input to one job")
			}
			r := &report{key: key, Stream: len(active) + 1, Attempt: 1, Network: "unknown", Provider: "unknown", Fabric: "unknown", Initialization: "unknown"}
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
		r.netLog = r.netLog || strings.HasPrefix(msg, "net/") || strings.Contains(msg, " via net/")
		r.observeTransport(msg, !info, event)
		r.observe(msg, level == "WARN")
		// Early environment diagnostics can precede CUDA device selection.
		// Only link a prior process-wide setting to the first Socket attempt.
		if process != "" && r.Attempt == 1 && r.Network == "socket" && r.NetPlugin != "loaded" {
			early := active[process+"[-1]"]
			if early != nil && early.Attempt == 1 && early.PluginDisabled && !early.commStart && early.Network == "unknown" {
				r.PluginDisabled = true
			}
		}
		if level == "WARN" && ofiRequestError(msg) {
			pending, separators = r, 0
		}
	}
	if scan.Err() != nil {
		return nil, errors.New("NCCL input failed or a line exceeded 1 MiB")
	}
	if len(reports) == 0 && aborted {
		return nil, errors.New("mpi_job_aborted: " + abortCheck)
	}
	if len(reports) == 0 {
		return nil, errors.New("no supported NCCL INFO or WARN lines, check the log format")
	}
	// Drop only entire streams which have no attempt or error evidence.
	// A file of fragments alone must still fail --require-efa.
	keep := make(map[int]bool)
	for _, r := range reports {
		r.conclude()
		if aborted {
			r.JobFailure = "mpi_job_aborted"
		}
		if r.evidence() {
			keep[r.Stream] = true
		}
	}
	if len(keep) == 0 {
		return reports, nil
	}
	ids := map[int]int{}
	out := reports[:0]
	for _, r := range reports {
		if !keep[r.Stream] {
			continue
		}
		if ids[r.Stream] == 0 {
			ids[r.Stream] = len(ids) + 1
		}
		r.Stream = ids[r.Stream]
		out = append(out, r)
	}
	return out, nil
}

// A plugin's NIC count describes discovery for one attempt. It can still be
// meaningful when topology construction or a later connection failed.
func (r *report) compareNICs(expected int) {
	if expected == 0 {
		return
	}
	r.Expected, r.NICCheck = expected, "unknown"
	if r.Provider != "efa" || r.NICs == nil || r.Finding == "conflicting_evidence" {
		return
	}
	r.NICCheck = "met"
	if *r.NICs < expected {
		r.NICCheck = "below_expected"
		if r.Finding == "efa_selected" {
			r.Finding = "efa_nic_shortfall"
			r.Check = "Compare the container allocation with efadump explain placement, then check device visibility and provider filters."
		}
	}
}

func (r *report) topologyEvidence() string {
	var b strings.Builder
	if m := r.Rail; m != nil {
		fmt.Fprintf(&b, "  rail=%s device=%d expected=%d observed=%d\n", m.Kind, m.Device, m.Expected, m.Observed)
	}
	if r.Protocol != "" {
		fmt.Fprintf(&b, "  protocol=%s\n", r.Protocol)
	}
	if r.GroupSize != nil {
		fmt.Fprintf(&b, "  topology_group_size=%d\n", *r.GroupSize)
	}
	if r.Fallback {
		b.WriteString("  sendrecv_fallback=true\n")
	}
	if r.Expected != 0 {
		fmt.Fprintf(&b, "  expected_efa=%d nic_check=%s\n", r.Expected, r.NICCheck)
	}
	if r.Framework != nil {
		fmt.Fprintf(&b, "  framework_exports hwloc_topology_init=%t hwloc_topology_load=%t\n", r.Framework.Init, r.Framework.Load)
	}
	return b.String()
}

// Explain reads NCCL startup logs and reports the evidence for each attempt.
func Explain(args []string, in io.Reader, dst, log io.Writer) error {
	fs := flag.NewFlagSet("explain nccl", flag.ContinueOnError)
	fs.SetOutput(log)
	fs.Usage = func() { fmt.Fprint(log, Usage) }
	asJSON := fs.Bool("json", false, "print one JSON object per attempt")
	showKey := fs.Bool("show-stream-key", false, "include host:pid[device] in private per-attempt JSON")
	summary := fs.Bool("summary", false, "summarize network selections across attempts")
	require := fs.Bool("require-efa", false, "fail if any attempt fails the EFA check")
	expectStreams := fs.Int("expect-streams", 0, "expected unique log streams in --summary")
	expected := fs.Int("expect-efa", 0, "minimum NICs for this process")
	framework := fs.String("framework", "", "trusted framework ELF shared library")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	var invalid bool
	fs.Visit(func(f *flag.Flag) {
		invalid = invalid || f.Name == "expect-streams" && (*expectStreams < 1 || *expectStreams > 1024 || !*summary) || f.Name == "expect-efa" && *expected < 1 || f.Name == "framework" && *framework == ""
	})
	if fs.NArg() != 0 || invalid || *showKey && (!*asJSON || *summary) || *summary && *framework != "" {
		return errors.New(strings.TrimSpace(Usage))
	}
	var exports *hwlocExports
	if *framework != "" {
		var err error
		if exports, err = inspectHWLoc(*framework); err != nil {
			return err
		}
	}
	rows, err := parseReports(in)
	if err != nil {
		return err
	}
	for _, r := range rows {
		r.compareNICs(*expected)
		if *summary {
			continue
		}
		if *showKey && r.key != "" && !strings.HasPrefix(r.key, "[") {
			r.StreamKey = r.key
		}
		if r.JobFailure != "" {
			r.Check += " " + abortCheck
		}
		r.Framework = exports
		if exports != nil && (exports.Init || exports.Load) && (r.Finding == "invalid_topology" || r.Finding == "efa_sendrecv_fallback") {
			r.Check += " The framework exports hwloc. Verify which implementation the process resolves."
		}
		if *asJSON {
			err = json.NewEncoder(dst).Encode(r)
		} else {
			nics := "unknown"
			if r.NICs != nil {
				nics = strconv.Itoa(*r.NICs)
			}
			evidence := r.transportText() + r.topologyEvidence()
			if r.JobFailure != "" {
				evidence += "  job_failure=" + r.JobFailure + "\n"
			}
			if r.ConnectError || r.CompletionError {
				evidence += fmt.Sprintf("  connect_error=%t ofi_completion_error=%t error_after_init=%t security_group_warning=%t\n",
					r.ConnectError, r.CompletionError, r.AfterInit, r.GroupWarning)
			}
			_, err = fmt.Fprintf(dst, "stream=%d attempt=%d network=%s provider=%s fabric=%s nics=%s init=%s\n  gdrdma_observed=%t gda_context_observed=%t\n%s  %s  %s\n",
				r.Stream, r.Attempt, r.Network, r.Provider, r.Fabric, nics, r.Initialization, r.GDRDMA, r.GDA, evidence, r.Finding, r.Check)
		}
		if err != nil {
			return err
		}
	}
	if *summary || *require {
		s := summarizeNCCL(rows)
		s.ExpectStreams = *expectStreams
		mismatch := s.ExpectStreams > 0 && s.ExpectStreams != s.Streams
		if mismatch {
			s.Checks["stream_count_mismatch"] = []string{"Check launcher log completeness and the expected number of host, PID and device streams."}
		}
		if *summary {
			if err := s.write(dst, *asJSON); err != nil {
				return err
			}
		}
		if *require && (s.Failed > 0 || s.JobFailure != "" || mismatch) {
			return errRequireEFA
		}
	}
	return nil
}
