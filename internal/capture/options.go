// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"time"

	"github.com/changhyuni/efadump/internal/trace"
)

type options struct {
	mode, source, read, list, write, provider, expressionFile string
	ofiOps                                                    string
	size, precision, direction, linkType                      string
	snapshot                                                  uint
	listSources, listLinks                                    bool
	target                                                    trace.Target
	duration                                                  time.Duration
	seconds, files                                            int
	summary, ascii, micro                                     bool
	hex, both                                                 int
}

func (c *options) flags(f *flag.FlagSet, o *output) {
	c.target.Flags(f)
	c.target.TaskFlags(f)
	f.StringVar(&c.ofiOps, "ofi-ops", "", "comma-separated OFI operations to attach")
	for _, name := range []string{"B", "buffer-size"} {
		f.IntVar(&c.target.BufferKiB, name, 4096, "live ring buffer in KiB")
	}
	for _, name := range []string{"D", "list-interfaces"} {
		f.BoolVar(&c.listSources, name, false, "list event sources")
	}
	for _, name := range []string{"L", "list-data-link-types"} {
		f.BoolVar(&c.listLinks, name, false, "list capture link types")
	}
	for _, name := range []string{"Q", "direction"} {
		f.StringVar(&c.direction, name, "inout", "local data direction: in, out or inout")
	}
	for _, name := range []string{"s", "snapshot-length"} {
		f.UintVar(&c.snapshot, name, 0, "full metadata records only")
	}
	for _, name := range []string{"y", "linktype"} {
		f.StringVar(&c.linkType, name, "WIRESHARK_UPPER_PDU", "capture link type")
	}
	for _, name := range []string{"i", "interface"} {
		f.StringVar(&c.source, name, "", "event source, see -D")
	}
	f.StringVar(&c.target.Layer, "layer", "driver", "driver, ofi, or both")
	f.DurationVar(&c.duration, "duration", 10*time.Second, "live capture window, 0 until interrupted or process exit")
	f.StringVar(&c.provider, "provider", "efa", "hook provider")
	f.StringVar(&c.read, "r", "", "read a capture or -")
	f.StringVar(&c.list, "V", "", "read capture paths")
	f.StringVar(&c.expressionFile, "F", "", "read filter from file")
	for _, name := range []string{"w", "pcapng"} {
		f.StringVar(&c.write, name, "", "save pcapng to a new file or -")
	}
	f.StringVar(&c.size, "C", "", "rotate by size")
	f.IntVar(&c.seconds, "G", 0, "rotate by event seconds")
	f.IntVar(&c.files, "W", 0, "number of rotated files")
	f.Uint64Var(&o.limit, "c", 0, "match limit")
	f.Uint64Var(&o.skip, "skip", 0, "skip first N matches before writing or printing")
	f.Uint64Var(&o.sample, "print-sampling", 0, "print every Nth match")
	f.Uint64Var(&o.min, "min-bytes", 0, "minimum size (retains failures)")
	f.BoolVar(&o.errorsOnly, "errors", false, "errors and retries")
	f.BoolVar(&o.json, "json", false, "JSON Lines")
	f.BoolVar(&o.countOnly, "count", false, "match count only")
	f.BoolVar(&o.tee, "print", false, "also print while saving")
	f.BoolVar(&c.summary, "mr-summary", false, "summarize driver MR lifetimes")
	f.BoolVar(&o.quiet, "q", false, "short output")
	for _, name := range []string{"#", "number"} {
		f.BoolVar(&o.number, name, false, "number rows")
	}
	f.BoolVar(&o.linkHeader, "e", false, "show Upper PDU link information")
	f.BoolVar(&o.lengths, "lengths", false, "show Upper PDU captured and original lengths")
	f.BoolFunc("x", "hex metadata", func(string) error { c.hex++; return nil })
	f.BoolVar(&c.ascii, "A", false, "ASCII metadata")
	f.BoolFunc("X", "hex and ASCII metadata", func(string) error { c.both++; return nil })
	f.BoolVar(&o.nano, "nano", false, "nanosecond display")
	f.BoolVar(&c.micro, "micro", false, "microsecond display")
	f.StringVar(&c.precision, "time-stamp-precision", "", "micro or nano")
	f.BoolFunc("v", "verbose", func(string) error { o.verbose++; return nil })
	f.BoolFunc("t", "timestamp format", func(string) error { o.ts++; return nil })
	for _, name := range []string{"n", "U", "l", "p", "no-promiscuous-mode", "packet-buffered", "immediate-mode"} {
		f.Bool(name, false, "already enabled")
	}
}

// Only expand the flag prefix. Paths, negative values and the expression are opaque.
func shortOptions(args []string, f *flag.FlagSet) []string {
	var out []string
	value := false
	for i, arg := range args {
		if value {
			out = append(out, arg)
			value = false
			continue
		}
		if len(arg) < 2 || arg[0] != '-' || arg == "--" {
			return append(out, args[i:]...)
		}
		name, _, joined := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		isBool := func(x *flag.Flag) bool {
			b, ok := x.Value.(interface{ IsBoolFlag() bool })
			return ok && b.IsBoolFlag()
		}
		if x := f.Lookup(name); x != nil {
			out = append(out, arg)
			value = !joined && !isBool(x)
			continue
		}
		if arg[1] == '-' || len(arg) == 2 {
			out = append(out, arg)
			continue
		}
		for j := 1; j < len(arg); j++ {
			key := arg[j : j+1]
			x := f.Lookup(key)
			if x == nil {
				out = append(out, "-"+arg[j:])
				break
			}
			out = append(out, "-"+key)
			if !isBool(x) {
				if j+1 < len(arg) {
					out = append(out, strings.TrimPrefix(arg[j+1:], "="))
				} else {
					value = true
				}
				break
			}
		}
	}
	return out
}

func (c *options) prepare(f *flag.FlagSet, in io.Reader, o *output) error {
	set := map[string]bool{}
	f.Visit(func(x *flag.Flag) { set[x.Name] = true })
	if (set["r"] && c.read == "") || (set["V"] && c.list == "") || ((set["w"] || set["pcapng"]) && c.write == "") || (set["F"] && c.expressionFile == "") || ((set["i"] || set["interface"]) && c.source == "") {
		return errors.New("missing input, output or source name")
	}
	if set["r"] && set["V"] {
		return errors.New("choose -r or -V")
	}
	args := f.Args()
	if c.mode == "read" && c.read == "" && c.list == "" && len(args) > 0 {
		c.read, args = args[0], args[1:]
	}
	if c.read != "" || c.list != "" {
		if c.source != "" || (c.mode != "" && c.mode != "read") {
			return errors.New("choose one source or capture file")
		}
		c.mode = "read"
	} else if c.mode == "read" {
		return errors.New("read requires a capture path")
	}
	if c.source != "" {
		if c.mode != "" || set["layer"] {
			return errors.New("use -i on its own, without a subcommand or --layer")
		}
		switch c.source {
		case "1", "driver", "efa":
			c.mode = "trace"
			c.target.Layer = "driver"
		case "2", "ofi":
			c.mode = "trace"
			c.target.Layer = "ofi"
		case "3", "both", "any":
			c.mode = "trace"
			c.target.Layer = "both"
		case "4", "hook":
			c.mode = "hook"
		case "5", "demo":
			c.mode = "demo"
		default:
			return errors.New("unknown source, see -D for event sources or use efadump devices for NICs")
		}
	}
	if !strings.EqualFold(c.linkType, "WIRESHARK_UPPER_PDU") && c.linkType != "252" {
		return errors.New("-y supports WIRESHARK_UPPER_PDU (252) only, see -L")
	}
	if c.snapshot != 0 && c.snapshot < snapLen {
		return errors.New("efadump requires complete metadata records, use -s 0 or a snapshot length of at least 65535")
	}
	if c.listSources || c.listLinks {
		if c.listSources && c.listLinks || c.write != "" || c.read != "" || c.list != "" || len(args) != 0 || c.expressionFile != "" {
			return errors.New("use -D or -L without capture files or filters")
		}
		return nil
	}
	if c.mode == "" {
		c.mode = "trace"
	}
	switch c.direction {
	case "inout":
	case "in", "out":
		if c.mode == "trace" && c.target.Layer == "driver" {
			return errors.New("-Q in or out requires data operations, use -i ofi or -i both, or omit -Q for driver registrations")
		}
	default:
		return errors.New("-Q expects in, out or inout")
	}
	if c.target.PID < 0 || c.target.PID > 1<<31-1 {
		return errors.New("invalid PID")
	}
	if set["ofi-ops"] && (c.ofiOps == "" || c.mode != "trace" || c.target.Layer == "driver") {
		return errors.New("--ofi-ops requires a nonempty list with -i ofi or -i both")
	}
	if set["cgroup-prefix"] && c.target.CgroupPrefix == "" || set["pod-uid"] && c.target.PodUID == "" {
		return errors.New("empty --cgroup-prefix or --pod-uid")
	}
	if set["comm"] && c.target.Comm == "" || set["cgroup"] && c.target.Cgroup == "" || set["wait-timeout"] && !c.target.Wait || set["expect-pids"] && !set["comm"] {
		return errors.New("check --comm, --cgroup, --expect-pids and --wait selectors")
	}
	if c.mode == "trace" {
		c.target.VerboseVerifier = o.verbose >= 2
		if err := c.target.ValidateSelection(); err != nil {
			return err
		}
		if b := c.target.BufferKiB; b < 4 || b > 262144 || b&(b-1) != 0 {
			return errors.New("-B expects a power of two from 4 to 262144 KiB")
		}
		if c.duration < 0 {
			return errors.New("duration must be nonnegative")
		}
		if l := c.target.Layer; l != "driver" && l != "ofi" && l != "both" {
			return errors.New("unknown --layer")
		}
	} else {
		if set["comm"] || set["cgroup"] || set["cgroup-prefix"] || set["pod-uid"] || set["wait"] || len(c.target.Additional) > 0 || set["B"] || set["buffer-size"] || set["layer"] || set["duration"] || set["lib"] || set["symbols"] {
			return errors.New("live capture options require a live source")
		}
		if set["pid"] && c.mode != "hook" {
			return errors.New("use a 'pid N' filter on recorded events")
		}
	}
	if c.mode == "hook" && !validProvider[c.provider] {
		return errors.New("unsupported hook provider")
	}
	if set["provider"] && c.mode != "hook" {
		return errors.New("--provider requires hook input, or use a 'provider NAME' filter")
	}
	if c.mode == "convert" && c.write == "" {
		return errors.New("convert requires -w")
	}
	if set["c"] && o.limit == 0 {
		return errors.New("-c must be positive")
	}
	if set["print-sampling"] {
		if o.sample == 0 || o.countOnly || c.write == "-" {
			return errors.New("--print-sampling needs a positive interval and text or JSON output, without --count or -w -")
		}
		if c.write != "" {
			o.tee = true
		}
	}
	if c.summary {
		o.regions = &mrStats{}
	}
	if err := c.display(o); err != nil {
		return err
	}
	if set["C"] || set["G"] || set["W"] {
		if c.write == "" || c.write == "-" || set["C"] == set["G"] {
			return errors.New("rotation requires -w PATH and exactly one of -C or -G")
		}
		if set["W"] && c.files <= 0 {
			return errors.New("-W must be positive")
		}
		r := &rotation{base: c.write, limit: c.files}
		if set["C"] {
			n, err := quantity(c.size, 1000000)
			if err != nil || n == 0 {
				return errors.New("invalid -C size")
			}
			if c.files > 128 {
				return errors.New("size ring supports at most 128 open files")
			}
			r.size = n
		} else {
			if c.seconds <= 0 || c.seconds > int((1<<63-1)/time.Second) {
				return errors.New("invalid -G seconds")
			}
			r.interval = time.Duration(c.seconds) * time.Second
			if _, err := r.name(time.Unix(0, 0)); err != nil {
				return err
			}
		}
		o.rotate = r
	}
	expr := strings.Join(args, " ")
	if c.expressionFile != "" {
		if len(args) > 0 {
			return errors.New("choose a filter expression or -F")
		}
		if c.expressionFile == "-" && (c.mode == "hook" || c.mode == "convert" || c.read == "-" || c.list != "") {
			return errors.New("stdin must have only one reader")
		}
		var err error
		expr, err = loadExpression(c.expressionFile, in)
		if err != nil {
			return err
		}
	}
	var err error
	o.filter, err = compileFilter(expr)
	if err == nil && o.filter == nil && (len(args) > 0 || c.expressionFile != "") {
		return errors.New("empty event filter")
	}
	if err != nil {
		return err
	}
	o.filter = withDirection(o.filter, c.direction)
	if c.summary && expr != "" {
		o.regions.process, err = projectFilter(expr, processOnly)
		if err != nil {
			return err
		}
	}
	if c.mode == "trace" && c.target.Layer != "driver" {
		f, err := projectFilter(expr, probeOnly)
		if err != nil {
			return err
		}
		return c.target.SelectOFI(c.ofiOps, withDirection(f, c.direction))
	}
	return nil
}

func (c *options) display(o *output) error {
	if o.verbose > 3 || o.ts > 5 || (o.quiet && o.verbose > 0) {
		return errors.New("choose -q or up to three -v flags, and at most five -t flags")
	}
	switch c.precision {
	case "":
	case "nano":
		o.nano = true
	case "micro":
		c.micro = true
	default:
		return errors.New("choose micro or nano")
	}
	if o.nano && c.micro {
		return errors.New("choose a single timestamp precision")
	}
	if c.hex > 2 || c.both > 2 {
		return errors.New("use -x, -xx, -X or -XX")
	}
	o.dumpHeader = c.hex == 2 || c.both == 2
	for key, enabled := range map[string]bool{"x": c.hex > 0, "X": c.both > 0, "A": c.ascii} {
		if enabled {
			if o.dump != "" {
				return errors.New("choose -A, -x or -X")
			}
			o.dump = key
		}
	}
	if o.tee && (c.write == "" || c.write == "-") {
		return errors.New("--print requires a named -w file")
	}
	if o.countOnly && (c.write != "" || o.json) {
		return errors.New("--count is incompatible with -w and --json")
	}
	if c.write != "" && o.json && !o.tee {
		return errors.New("use --print with --json and a named -w file")
	}
	text := o.number || o.quiet || o.dump != "" || o.ts > 0 || o.verbose > 0 || o.nano || c.micro || o.lengths || o.linkHeader
	if text && (o.json || o.countOnly) {
		return errors.New("text flags require text output")
	}
	return nil
}

func loadExpression(path string, in io.Reader) (string, error) {
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		in = f
	}
	b, err := io.ReadAll(io.LimitReader(in, 65537))
	if err != nil {
		return "", err
	}
	if len(b) > 65536 {
		return "", errors.New("filter file exceeds 64 KiB")
	}
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		lines[i], _, _ = strings.Cut(line, "#")
	}
	return strings.Join(lines, " "), nil
}
