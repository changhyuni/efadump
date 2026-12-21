// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/changhyuni/efadump/internal/trace"
)

var errLimit = errors.New("capture limit reached")

const sources = "1. driver  EFA kernel memory registrations (host PID required)\n" +
	"2. ofi     EFA libfabric provider returns (host PID required)\n" +
	"3. both    driver + ofi (host PID required)\n" +
	"4. hook    libfabric FI_HOOK=trace log on stdin\n" +
	"5. demo    synthetic EFA event sequence\n"

// Run parses tcpdump-style arguments and streams events to the selected output.
func Run(ctx context.Context, args []string, in io.Reader, dst, log io.Writer, usage string) error {
	if len(args) == 0 {
		_, err := fmt.Fprint(dst, usage)
		return err
	}
	cmd := args[0]
	switch cmd {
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
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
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
			err = trace.Demo(o.emit)
		case "hook":
			err = hook(in, o, c.provider, uint32(c.target.PID))
		case "read":
			err = readInputs(c.read, c.list, in, o)
		case "convert":
			err = convert(in, o)
		case "trace":
			err = trace.Live(ctx, c.target, c.duration, o.emit, log)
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
