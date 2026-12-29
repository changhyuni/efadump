// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/changhyuni/efadump/internal/capture"
	"github.com/changhyuni/efadump/internal/ec2"
	"github.com/changhyuni/efadump/internal/host"
	"github.com/changhyuni/efadump/internal/nccl"
	"github.com/changhyuni/efadump/internal/placement"
	"github.com/changhyuni/efadump/internal/trace"
	"github.com/changhyuni/efadump/internal/version"
)

const usage = "efadump v" + version.Current + " | EFA event metadata, UTC\n" + `Usage:
  efadump -D | -L | --version
  efadump -i driver|ofi|both --pid HOST_PID [--pid HOST_PID ...] [options] [filter]
  efadump -i driver|ofi|both --comm NAME [--wait] [--cgroup PATH] [options] [filter]
  efadump -i demo|hook [options] [filter]
  efadump -r FILE | -V FILELIST [options] [filter]
  efadump demo | hook | trace | read | convert [options] [filter]
  efadump explain mr -r FILE [--pid PID] [--counters FILE] [--json]
  efadump explain nccl [--expect-efa N] [--require-efa] [--expect-streams N] [--summary | --framework FILE] [--json] [--show-stream-key] < job.log
  efadump explain placement --expect-efa N [--json] < placement.json
  efadump explain placement --expect-efa N --namespace NS --pod POD --container NAME [--json]
  efadump explain security-groups --interfaces FILE [--require-self-rules] [--json] < groups.json
  efadump explain security-groups --instances ID,ID [--show-ids] [--require-self-rules] [--json]  (read-only AWS CLI v2)
  efadump devices [--json] [--demo]
  efadump topology [--summary] [--gpu PCI_ID] [--device RDMA_NAME|PCI_ID] [--json] [--demo]
  efadump doctor [--pid HOST_PID] [--lib FILE] [--symbols DEBUG_FILE]
                 [--expect-fabric efa|efa-direct] [--json]
  efadump doctor --nccl-plugin FILE [--json]  (run inside the workload image)
  efadump peers (--pid HOST_PID ... | --comm NAME [--wait] | --demo)
                 [--duration 10s] [--show-addresses [--interfaces FILE]] [--json]
  efadump counters (--device DEVICE ... | --all-efa) [--scope port|device|both]
                   [--port 1] [--interval 1s] [--samples 10] [--json]
                   [--sum] [--fields NAMES | --directions] [--nonzero] [--gb-per-sec]

Select:
  -D, --list-interfaces   list sources. Use efadump devices for physical NICs
  -i, --interface SOURCE  source name or number. any selects driver + ofi
  -L, --list-data-link-types  show the capture link type
  -y, --linktype TYPE     WIRESHARK_UPPER_PDU or 252
  -s, --snapshot-length N complete metadata only, use 0 or at least 65535
  -Q, --direction DIR     in (read/recv/trecv), out (write/send/tsend), inout (all)
                          Local data requests include retries and errors.
  --comm NAME           exact task name, use --wait [--wait-timeout 30s] for startup
  --cgroup PATH         exact v2 path, --expect-pids N waits for N names with --wait
  --cgroup-prefix PATH  cgroup v2 subtree including its root
  --pod-uid UID         Kubernetes pod cgroup, independent of the container ID
  --ofi-ops LIST        OFI operations to attach (default all). Use mr for registrations.
                        Data probes can reduce throughput and drop trace events.
  --pid HOST_PID        up to 16 explicit live PIDs, one PID for a hook
  -B, --buffer-size KiB per-PID live ring, power of two from 4 to 262144 (4096 default)
  --duration TIME       live window (10s), 0 until interrupted or PID exits
  --skip N              skip the first N matches before saving or printing
  -c N                  stop after N further matches
  -F FILE               read one filter, # starts a comment
  --min-bytes N         legacy size threshold, always keep errors/retries
  --errors              keep only errors and retryable returns
  --provider NAME       FI_HOOK input provider, default efa
  --layer driver|ofi|both  live source with trace or --pid
  --lib FILE --symbols FILE  mapped DSO and matching debug symbols

Display:
  --json | --count      JSON Lines or just the match count
  -q | -v/-vv/-vvv      brief or expanded text, -vv includes full verifier errors
  -t/-tt/-ttt/-tttt/-ttttt  none, epoch, previous delta, date, first delta
  --nano | --micro      timestamp display precision
  -# | --number         show original match numbers
  -e, --lengths         show link type and Upper PDU lengths, respectively
  -A/-x/-X              normalized metadata in ASCII, hex, or both
  -xx/-XX               include the normalized Wireshark Upper PDU header
  -n/-nn -l -U -p       numeric output, immediate writes, no promiscuous mode
                        --packet-buffered --immediate-mode --no-promiscuous-mode
  --mr-summary          driver lifetime and registration path totals on stderr

Save:
  -w FILE               new pcapng file, - for stdout
  --print               also print events while saving to a named file
  --print-sampling N    print every Nth match, save all selected events
  -C SIZE [-W N]        size rotation, decimal MB unless a unit is specified
  -G SEC [-W N]         rotate by event time, stop after N time slices

Filters (quote the expression after all options):
  Group with (), then not, and, or. Adjacent terms imply and.
  pid tid bytes len rc cq_err prov_errno call_ns call   = != < <= > >=  (1MiB, 3us)
  op source provider status hmem remote tag    = !=
  write read send recv mr cq retry error inbound outbound driver ofi hook dmabuf incomplete

Examples:
  efadump -nnvv -i demo -Q out -c 2 'write and bytes >= 1MiB'
  efadump -i both --pid 1234 --ofi-ops mr -nn -s0 -w registrations.pcapng
  efadump -r registrations.pcapng --mr-summary mr
  efadump -i ofi --pid 1234 --ofi-ops write -Q out --duration 2s -c 1000 -w nccl-writes.pcapng
  efadump -r nccl-writes.pcapng -q -c 10 'write'
  efadump -i demo -w - | wireshark -k -i -
  efadump trace --pid 1234 --layer driver --mr-summary

Live tracing requires Linux x86-64. Replay and explain also support macOS.
Only efadump Upper PDU captures are supported. Filters examine event fields.
Captures exclude payloads, memory addresses and RDMA keys. Peer addresses require --show-addresses.
`

func run(ctx context.Context, args []string, in io.Reader, dst, log io.Writer) error {
	if len(args) == 0 {
		_, err := fmt.Fprint(dst, usage)
		return err
	}
	cmd := args[0]
	switch cmd {
	case "devices":
		return host.Devices(args[1:], host.RDMARoot, dst, log)
	case "topology":
		return host.Topology(args[1:], "/sys", dst, log)
	case "explain":
		if len(args) > 1 {
			switch args[1] {
			case "mr":
				return capture.ExplainMR(args[2:], in, dst, log)
			case "nccl":
				return nccl.Explain(args[2:], in, dst, log)
			case "placement":
				return placement.Explain(ctx, args[2:], in, dst, log)
			case "security-groups":
				return ec2.Explain(ctx, args[2:], in, dst, log)
			}
		}
		if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
			_, err := fmt.Fprint(dst, capture.MRUsage, nccl.Usage, placement.Usage, ec2.Usage)
			return err
		}
		return errors.New(strings.TrimSpace(capture.MRUsage + nccl.Usage + placement.Usage + ec2.Usage))
	case "help", "-h", "--help":
		_, err := fmt.Fprint(dst, usage)
		return err
	case "--version":
		_, err := fmt.Fprintln(dst, "efadump", version.Current)
		return err
	case "doctor":
		return doctor(args[1:], dst, log)
	case "peers":
		return trace.Peers(ctx, args[1:], dst, log)
	case "counters":
		return host.Counters(ctx, args[1:], dst, log)
	}
	return capture.Run(ctx, args, in, dst, log, usage)
}
