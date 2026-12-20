// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const version = "0.4.0"

var errLimit = errors.New("capture limit reached")

const sources = "1. driver  EFA kernel memory registrations (host PID required)\n" +
	"2. ofi     EFA libfabric provider returns (host PID required)\n" +
	"3. both    driver + ofi (host PID required)\n" +
	"4. hook    libfabric FI_HOOK=trace log on stdin\n" +
	"5. demo    synthetic EFA event sequence\n"
const usage = "efadump v" + version + " | EFA event metadata, UTC\n" + `Usage:
  efadump -D | -L | --version
  efadump -i driver|ofi|both --pid HOST_PID [--duration 10s] [options] [filter]
  efadump -i demo|hook [options] [filter]
  efadump -r FILE | -V FILELIST [options] [filter]
  efadump demo | hook | trace | read | convert [options] [filter]
  efadump explain nccl [--expect-efa N] [--require-efa] [--summary | --framework FILE] [--json] < job.log
  efadump explain placement --expect-efa N [--json] < placement.json
  efadump explain placement --expect-efa N --namespace NS --pod POD --container NAME [--json]
  efadump explain security-groups --interfaces FILE [--json] < groups.json
  efadump explain security-groups --instances ID,ID [--show-ids] [--json]  (read-only AWS CLI v2)
  efadump devices [--json] [--demo]
  efadump topology [--gpu PCI_ID] [--device RDMA_NAME|PCI_ID] [--json] [--demo]
  efadump doctor [--pid HOST_PID] [--lib FILE] [--symbols DEBUG_FILE]
                 [--expect-fabric efa|efa-direct] [--json]
  efadump doctor --nccl-plugin FILE [--json]  (run inside the workload image)
  efadump counters (--device DEVICE ... | --all-efa) [--scope port|device|both]
                   [--port 1] [--interval 1s] [--samples 10] [--json]

Select:
  -B KiB                live ring, power of two from 4 to 262144 (4096 default)
  --duration TIME       live window, 0 until interrupted or PID exits
  -c N                  stop after N matching events
  -F FILE               read one filter, # starts a comment
  --min-bytes N         legacy size threshold, always keep errors/retries
  --errors              keep only errors and retryable returns
  --provider NAME       FI_HOOK input provider, default efa
  --layer driver|ofi|both  live source with trace or --pid
  --lib FILE --symbols FILE  mapped DSO and matching debug symbols

Display:
  --json | --count      JSON Lines or just the match count
  -q | -v/-vv/-vvv      brief or expanded text
  -t/-tt/-ttt/-tttt/-ttttt  none, epoch, previous delta, date, first delta
  --nano | --micro      timestamp display precision
  -# | --number         number displayed events
  -A/-x/-X              normalized metadata in ASCII, hex, or both
  -n/-nn -l -U          numeric output and immediate writes are the default
  --mr-summary          driver registration/lifetime counters on stderr

Save:
  -w FILE               new pcapng file, - for stdout
  --print               also print events while saving to a named file
  -C SIZE [-W N]        size rotation, decimal MB unless a unit is specified
  -G SEC [-W N]         rotate by event time, stop after N time slices

Filters (quote the expression after all options):
  Group with (), then not, and, or. Adjacent terms imply and.
  pid tid bytes len rc cq_err prov_errno call_ns call   = != < <= > >=  (1MiB, 3us)
  op source provider status hmem remote tag    = !=
  write read send recv mr cq retry error driver ofi hook dmabuf incomplete

Examples:
  efadump -i demo -nn -c 2 'write and bytes >= 1MiB'
  efadump -r job.pcapng -tttt 'pid 4242 and (retry or error)'
  efadump -i demo -w - | wireshark -k -i -
  efadump trace --pid 1234 --layer driver --mr-summary

Only efadump Upper PDU captures are supported. Filters examine event fields.
No network payload, raw addresses or RDMA keys are captured.
`

func run(ctx context.Context, args []string, in io.Reader, dst, log io.Writer) error {
	if len(args) == 0 {
		_, err := fmt.Fprint(dst, usage)
		return err
	}
	cmd := args[0]
	switch cmd {
	case "devices":
		return devices(args[1:], rdmaRoot, dst, log)
	case "topology":
		return topology(args[1:], "/sys", dst, log)
	case "explain":
		if len(args) > 1 {
			switch args[1] {
			case "nccl":
				return explainNCCL(args[2:], in, dst, log)
			case "placement":
				return explainPlacement(ctx, args[2:], in, dst, log)
			case "security-groups":
				return explainSecurityGroups(ctx, args[2:], in, dst, log)
			}
		}
		if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
			_, err := fmt.Fprint(dst, ncclUsage, placementUsage, groupUsage)
			return err
		}
		return errors.New(strings.TrimSpace(ncclUsage + placementUsage + groupUsage))
	case "help", "-h", "--help":
		_, err := fmt.Fprint(dst, usage)
		return err
	case "--version":
		_, err := fmt.Fprintln(dst, "efadump", version)
		return err
	case "-D", "--list-interfaces":
		_, err := fmt.Fprint(dst, sources)
		return err
	case "-L", "--list-data-link-types":
		_, err := fmt.Fprintln(dst, "252 WIRESHARK_UPPER_PDU (efadump/1 JSON event metadata)")
		return err
	}
	if strings.HasPrefix(cmd, "--extcap-") || cmd == "--capture" || cmd == "--fifo" {
		return extcap(ctx, args, dst, log)
	}
	if cmd == "doctor" || cmd == "counters" {
		return inspect(ctx, cmd, args[1:], dst, log)
	}
	if strings.HasPrefix(cmd, "-") {
		cmd = ""
	} else {
		args = args[1:]
	}
	switch cmd {
	case "", "trace", "hook", "demo", "read", "convert":
	default:
		return errors.New("unknown command, see efadump --help")
	}
	o := &output{dst: dst}
	c := options{mode: cmd}
	fs := flag.NewFlagSet("efadump", flag.ContinueOnError)
	fs.SetOutput(log)
	c.flags(fs, o)
	if err := fs.Parse(shortOptions(args, fs)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := c.prepare(fs, in, o); err != nil {
		return err
	}
	defer o.summarize(log)
	err := withCapture(c.write, o, func() error {
		var err error
		switch c.mode {
		case "demo":
			err = demo(o)
		case "hook":
			err = hook(in, o, c.provider, uint32(c.target.pid))
		case "read":
			err = readInputs(c.read, c.list, in, o)
		case "convert":
			err = convert(in, o)
		case "trace":
			err = live(ctx, c.target, c.duration, o, log)
		}
		if err == errLimit {
			return nil
		}
		return err
	})
	if err == nil && o.countOnly {
		_, err = fmt.Fprintln(dst, o.shown)
	}
	return err
}

func inspect(ctx context.Context, cmd string, args []string, dst, log io.Writer) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(log)
	var t target
	var expect, plugin string
	var cfg counterConfig
	o := &output{dst: dst}
	if cmd == "doctor" {
		targetFlags(fs, &t)
		fs.StringVar(&plugin, "nccl-plugin", "", "inspect a trusted NET plugin in the current environment")
		fs.StringVar(&expect, "expect-fabric", "", "require a complete efa or efa-direct reference symbol family")
		fs.BoolVar(&o.json, "json", false, "print one JSON diagnostic report")
	} else {
		cfg.flags(fs)
		fs.BoolVar(&o.json, "json", false, "print JSON Lines")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if t.pid < 0 || t.pid > 1<<31-1 {
		return errors.New("invalid PID")
	}
	if cmd == "doctor" {
		var checkPlugin, providerFlags bool
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "nccl-plugin":
				checkPlugin = true
			case "pid", "lib", "symbols", "expect-fabric":
				providerFlags = true
			}
		})
		if checkPlugin {
			if providerFlags || plugin == "" {
				return errors.New("use doctor --nccl-plugin FILE [--json] in the workload environment")
			}
			return doctorNCCL(plugin, o.json, dst)
		}
		return doctor(t, expect, o.json, dst)
	}
	if cfg.scope == "device" {
		var portSet bool
		fs.Visit(func(f *flag.Flag) { portSet = portSet || f.Name == "port" })
		if portSet {
			return errors.New("--port requires --scope port or both")
		}
	}
	return counters(ctx, cfg, o)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// Release a blocked stdin reader on a pipe as well as detaching live probes.
	go func() { <-ctx.Done(); _ = os.Stdin.Close() }()
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	interrupted := ctx.Err() != nil
	stop()
	if err != nil {
		if interrupted && (errors.Is(err, os.ErrClosed) || errors.Is(err, context.Canceled)) {
			return
		}
		fmt.Fprintln(os.Stderr, "efadump:", err)
		os.Exit(1)
	}
}
