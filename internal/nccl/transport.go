// SPDX-License-Identifier: BSD-2-Clause
package nccl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
)

var (
	socketInterface = regexp.MustCompile(`^net/socket\s*:\s*using\s+\[`)
	socketChannel   = regexp.MustCompile(`^channel [0-9]+(?:/[0-9]+)?\s*: .+ via net/socket/[0-9]+(?:\s|$)`)
	socketSetting   = regexp.MustCompile(`^nccl_net(?: set by environment to |\s*=\s*)socket\.?$`)
	disabledPlugin  = regexp.MustCompile(`^(?:net/plugin\s*:\s*)?(?:nccl_net_plugin(?: set by environment to |\s*=\s*)|plugin name set by env(?:ironment)? to )["']?none["']?\.?$`)
)

// Network selection, interface enumeration and a channel route are different
// observations. Keep them on the attempt that emitted each line.
type transportEvidence struct {
	NetPlugin       string `json:"net_plugin,omitempty"`
	OFIFailure      string `json:"ofi_failure,omitempty"`
	SocketInterface bool   `json:"socket_interface,omitempty"`
	SocketChannel   bool   `json:"socket_channel,omitempty"`
	PluginDisabled  bool   `json:"plugin_disabled,omitempty"`
	SocketForced    bool   `json:"socket_forced,omitempty"`
}

// Recognize both legacy and current NCCL loader messages. A version-specific
// symbol miss is normal during ABI negotiation. CollNet and tuner messages
// say nothing about the NET plugin.
func pluginEvent(msg string) string {
	if strings.HasPrefix(msg, "net/plugin :") {
		msg = "net/plugin:" + strings.TrimPrefix(msg, "net/plugin :")
	}
	switch {
	case strings.HasPrefix(msg, "net/plugin: no plugin found ("),
		strings.HasPrefix(msg, "net/plugin: could not find:"):
		return "not_found"
	case strings.HasPrefix(msg, "net/plugin: plugin load returned "),
		strings.HasPrefix(msg, "net/plugin: most recent plugin load returned "),
		strings.HasPrefix(msg, "net/plugin: ") && (strings.Contains(msg, ": cannot open shared object file:") || strings.Contains(msg, ": undefined symbol:")):
		return "load_error"
	case strings.HasPrefix(msg, "net/plugin: failed to find ncclnetplugin symbol ("),
		strings.HasPrefix(msg, "external network plugin ") && strings.HasSuffix(msg, " is unsupported"):
		return "unsupported"
	case strings.HasPrefix(msg, "net/plugin: loaded net plugin "),
		strings.HasPrefix(msg, "successfully loaded external network plugin "):
		return "loaded"
	case strings.HasPrefix(msg, "net/plugin: using internal network plugin"):
		return "internal"
	}
	return ""
}

func (r *report) observeTransport(msg string, warn bool, event string) {
	// NCCL can try more than one name or plugin. A failed lookup on its
	// own cannot override a successful load or an observed OFI call.
	if event == "loaded" || strings.HasPrefix(msg, "net/ofi ") {
		r.NetPlugin = "loaded"
	} else if event != "" && r.NetPlugin != "loaded" && (event != "internal" || r.NetPlugin == "") {
		r.NetPlugin = event
	}
	if warn {
		switch {
		case strings.HasPrefix(msg, "net/ofi couldn't open cq."), strings.HasPrefix(msg, "net/ofi couldn't open cq:"):
			r.OFIFailure = "cq_open"
		case strings.HasPrefix(msg, "net/ofi aws-ofi-nccl initialization failed"),
			strings.HasPrefix(msg, "net/ofi caught exception in plugin init"),
			strings.HasPrefix(msg, "net/ofi initializing plugin failed"):
			r.pluginFailed = true
			if r.OFIFailure == "" {
				r.OFIFailure = "initialization"
			}
		}
		return
	}
	switch {
	case socketInterface.MatchString(msg):
		r.SocketInterface = true
	case socketChannel.MatchString(msg):
		r.SocketChannel = true
	case disabledPlugin.MatchString(msg):
		r.PluginDisabled = true
	case socketSetting.MatchString(msg):
		r.SocketForced = true
	}
}

func (r *report) transportCheck() string {
	switch {
	case r.PluginDisabled:
		return "NCCL_NET_PLUGIN=none disables external network plugins. Confirm the launcher setting. For EFA, enable the NET plugin and repeat the run."
	case r.SocketForced:
		return "NCCL_NET explicitly requests Socket. Review the launcher setting and repeat the run."
	case r.OFIFailure == "cq_open":
		return "OFI could not open a completion queue. Check libfabric and driver compatibility, CQ resources and create_cq_err on the worker."
	case r.OFIFailure == "initialization":
		return "OFI initialization failed. Inspect the preceding NET/OFI warning and EFA device visibility in the workload."
	case r.NetPlugin == "unsupported":
		return "Compare the NCCL and NET plugin ABI versions with efadump doctor --nccl-plugin FILE."
	case r.NetPlugin == "load_error":
		return "Check the NET plugin dependencies and ABI in the exact image used by the rank."
	case r.NetPlugin == "not_found":
		return "Run efadump doctor --nccl-plugin FILE in the workload to check NCCL_NET_PLUGIN and LD_LIBRARY_PATH. Inspect the loader cache separately."
	case r.NetPlugin == "loaded":
		return "The NET plugin loaded. Check its initialization, EFA visibility and the launcher's NCCL_NET setting."
	default:
		return "If EFA was expected, check NCCL_NET and the NET plugin search path in the workload."
	}
}

func (r *report) transportText() string {
	var b strings.Builder
	if r.NetPlugin != "" {
		fmt.Fprintf(&b, "  net_plugin=%s\n", r.NetPlugin)
	}
	if r.OFIFailure != "" {
		fmt.Fprintf(&b, "  ofi_failure=%s\n", r.OFIFailure)
	}
	if r.PluginDisabled {
		b.WriteString("  plugin_disabled=true\n")
	}
	if r.SocketInterface || r.SocketChannel || r.SocketForced {
		fmt.Fprintf(&b, "  socket_interface=%t socket_channel=%t socket_forced=%t\n", r.SocketInterface, r.SocketChannel, r.SocketForced)
	}
	return b.String()
}

type summary struct {
	JobFailure    string              `json:"job_failure,omitempty"`
	ExpectStreams int                 `json:"expected_streams,omitempty"`
	Checks        map[string][]string `json:"checks"`
	Streams       int                 `json:"streams"`
	Attempts      int                 `json:"attempts"`
	EFA           int                 `json:"efa_selected"`
	Socket        int                 `json:"socket_selected"`
	Other         int                 `json:"other_selected"`
	Unconfirmed   int                 `json:"unconfirmed"`
	Failed        int                 `json:"efa_checks_failed"`
	Findings      map[string]int      `json:"findings"`
	OFIFailures   map[string]int      `json:"ofi_failures,omitempty"`
}

func summarizeNCCL(rows []*report) summary {
	s := summary{Checks: make(map[string][]string), Attempts: len(rows), Findings: map[string]int{}, OFIFailures: map[string]int{}}
	for _, r := range rows {
		if r.JobFailure != "" {
			s.JobFailure = r.JobFailure
			s.Checks["mpi_job_aborted"] = []string{abortCheck}
		}
		s.Streams = max(s.Streams, r.Stream)
		s.Findings[r.Finding]++
		if r.Check != "" && !slices.Contains(s.Checks[r.Finding], r.Check) {
			s.Checks[r.Finding] = append(s.Checks[r.Finding], r.Check)
		}
		if r.OFIFailure != "" {
			s.OFIFailures[r.OFIFailure]++
		}
		switch {
		case r.Finding == "conflicting_evidence":
			s.Unconfirmed++
		case r.Network == "socket":
			s.Socket++
		case r.Network == "libfabric" && r.Provider == "efa":
			s.EFA++
		case r.Network == "unknown" || r.Network == "libfabric" && r.Provider == "unknown":
			s.Unconfirmed++
		default:
			s.Other++
		}
		// SENDRECV can run on EFA. A successful provider selection by
		// itself does not establish that NCCL selected that network.
		if (r.Finding != "efa_selected" && r.Finding != "efa_sendrecv_fallback") || r.OFIFailure != "" ||
			(r.Expected > 0 && r.NICCheck != "met") {
			s.Failed++
		}
	}
	return s
}

func (s summary) write(w io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(w).Encode(s)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "streams=%d attempts=%d efa_selected=%d socket_selected=%d other_selected=%d unconfirmed=%d efa_checks_failed=%d\n",
		s.Streams, s.Attempts, s.EFA, s.Socket, s.Other, s.Unconfirmed, s.Failed)
	if s.JobFailure != "" {
		fmt.Fprintf(&b, "  job_failure=%s\n", s.JobFailure)
	}
	if s.ExpectStreams > 0 {
		fmt.Fprintf(&b, "  expected_streams=%d\n", s.ExpectStreams)
	}
	writeCounts := func(label string, counts map[string]int) {
		for _, name := range slices.Sorted(maps.Keys(counts)) {
			fmt.Fprintf(&b, "  %s=%s attempts=%d\n", label, name, counts[name])
		}
	}
	writeCounts("finding", s.Findings)
	writeCounts("ofi_failure", s.OFIFailures)
	for _, name := range slices.Sorted(maps.Keys(s.Checks)) {
		fmt.Fprintf(&b, "  check[%s] %s\n", name, strings.Join(s.Checks[name], " "))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

var errRequireEFA = errors.New("NCCL job failed the EFA check, inspect the findings and launcher status")
