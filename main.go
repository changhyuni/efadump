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
	"time"
)

const version = "0.3.0"
const usage = `efadump v` + version + `  |  EFA call metadata, UTC
  efadump demo [--json | -w demo.pcapng]
  efadump doctor [--pid HOST_PID] [--lib FILE] [--symbols DEBUG_FILE]
  efadump trace --pid HOST_PID [--layer driver|ofi|both] [--duration 10s]
                 [--lib FILE] [--symbols DEBUG_FILE]
  efadump hook [--provider efa] [--pid LOG_PID] < libfabric-stderr
  efadump convert -w FILE < events.jsonl
  efadump counters --device DEVICE [--port 1] [--interval 1s] [--samples 10]
  For demo, trace, hook, convert use -w FILE or -w - to stream pcapng.
  Event options: --json, --errors, --min-bytes N. JSON and -w are exclusive.
  Counters support --json. They are port-wide, not PID scoped.
  Use only on workloads you administer. Trace defaults to driver MR calls.
`

func run(ctx context.Context, args []string, in io.Reader, dst, log io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(dst, usage)
		return nil
	}
	cmd := args[0]
	if cmd == "--version" {
		fmt.Fprintln(dst, "efadump", version)
		return nil
	}
	if strings.HasPrefix(cmd, "--extcap-") || cmd == "--capture" || cmd == "--fifo" {
		return extcap(ctx, args, dst, log)
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(log)
	var t target
	var duration time.Duration
	var provider, write string
	var cfg counterConfig
	o := &output{dst: dst}
	switch cmd {
	case "trace", "doctor", "hook", "demo", "counters", "convert":
	default:
		return errors.New("unknown command, see efadump --help")
	}
	if cmd != "doctor" {
		fs.BoolVar(&o.json, "json", false, "write one JSON object per line")
	}
	if cmd == "trace" || cmd == "doctor" {
		fs.IntVar(&t.pid, "pid", 0, "host process ID")
		fs.StringVar(&t.lib, "lib", "", "path to the exact mapped libfabric or EFA provider image")
		fs.StringVar(&t.symbols, "symbols", "", "separate symbols with the same GNU build ID")
	}
	if cmd == "trace" {
		fs.StringVar(&t.layer, "layer", "driver", "driver, ofi, or both")
		fs.DurationVar(&duration, "duration", 10*time.Second, "capture window")
	}
	if cmd == "hook" {
		fs.IntVar(&t.pid, "pid", 0, "PID in trace log, 0 allows any PID in input")
		fs.StringVar(&provider, "provider", "efa", "log provider (efa, efa-direct, sockets, tcp, tcp;ofi_rxm, shm)")
	}
	if cmd == "counters" {
		cfg.flags(fs)
	}
	if cmd == "trace" || cmd == "hook" || cmd == "demo" || cmd == "convert" {
		fs.StringVar(&write, "w", "", "write pcapng to a new file, or - for stdout")
		fs.StringVar(&write, "pcapng", "", "same as -w")
		fs.BoolVar(&o.errorsOnly, "errors", false, "show only errors and retries")
		fs.Uint64Var(&o.min, "min-bytes", 0, "minimum known size, always show errors and retries")
	}
	if err := fs.Parse(args[1:]); err != nil {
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
		return doctor(t, dst)
	}
	if cmd == "counters" {
		return counters(ctx, cfg, o)
	}
	if write != "" && o.json {
		return errors.New("choose either --json or -w")
	}
	if cmd == "trace" && t.pid == 0 {
		return errors.New("trace requires --pid HOST_PID")
	}
	if cmd == "convert" && write == "" {
		return errors.New("convert requires -w FILE or -w -")
	}
	defer o.summarize(log)
	return withCapture(write, o, func() error {
		switch cmd {
		case "demo":
			return demo(o)
		case "hook":
			return hook(in, o, provider, uint32(t.pid))
		case "convert":
			return convert(in, o)
		}
		return live(ctx, t, duration, o, log)
	})
}
func main() {
	if len(os.Args) > 1 && (os.Args[1] == "hook" || os.Args[1] == "convert") {
		// Scanner can wait on a pipe. Keep the default SIGINT behavior.
		if err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "efadump:", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "efadump:", err)
		os.Exit(1)
	}
}
