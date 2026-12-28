// SPDX-License-Identifier: BSD-2-Clause
//go:build linux || darwin

package capture

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/changhyuni/efadump/internal/trace"
	"github.com/changhyuni/efadump/internal/version"
)

const extcapConfig = `arg {number=0}{call=--pid}{display=Host process ID}{type=unsigned}{required=true}{save=false}{tooltip=One workload you administer}
arg {number=1}{call=--layer}{display=Trace layer}{type=selector}
value {arg=1}{value=driver}{display=Driver registrations}{default=true}
value {arg=1}{value=ofi-mr}{display=OFI registrations only}
value {arg=1}{value=both-mr}{display=Driver and OFI registrations only}
value {arg=1}{value=ofi}{display=All OFI calls (high overhead)}
value {arg=1}{value=both}{display=Driver and all OFI calls (high overhead)}
arg {number=2}{call=--seconds}{display=Capture duration in seconds}{type=unsigned}{range=1,3600}{default=10}
arg {number=3}{call=--errors}{display=Only errors and retries}{type=boolflag}
arg {number=4}{call=--min-bytes}{display=Minimum request size in bytes}{type=unsigned}{default=0}
`

// Wireshark treats stderr as a capture failure. Show overhead in the
// selector and apply the same attachment limits as the CLI.
func selectExtcapLayer(t *trace.Target) error {
	switch t.Layer {
	case "driver", "ofi", "both":
		return nil
	case "ofi-mr", "both-mr":
		t.Layer = strings.TrimSuffix(t.Layer, "-mr")
		return t.SelectOFI("mr", nil)
	default:
		return errors.New("choose a supported extcap trace layer")
	}
}

func openFIFO(ctx context.Context, path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeNamedPipe == 0 {
		return nil, errors.New("expected a named pipe from Wireshark")
	}
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	for {
		fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if errors.Is(err, unix.ENXIO) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-timeout.C:
				return nil, errors.New("timed out waiting for Wireshark FIFO reader")
			case <-time.After(25 * time.Millisecond):
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(fd), path)
		after, err := f.Stat()
		if err != nil || after.Mode()&os.ModeNamedPipe == 0 || !os.SameFile(st, after) {
			f.Close()
			return nil, errors.New("capture FIFO changed")
		}
		return f, nil
	}
}

func extcap(ctx context.Context, args []string, dst, log io.Writer) error {
	fs := flag.NewFlagSet("efadump extcap", flag.ContinueOnError)
	fs.SetOutput(log)
	interfaces := fs.Bool("extcap-interfaces", false, "list sources")
	dlts := fs.Bool("extcap-dlts", false, "list link types")
	config := fs.Bool("extcap-config", false, "list controls")
	start := fs.Bool("capture", false, "start capture")
	name := fs.String("extcap-interface", "", "selected interface")
	fs.String("extcap-version", "", "Wireshark version")
	filter := fs.String("extcap-capture-filter", "", "capture filter")
	fifo := fs.String("fifo", "", "Wireshark named pipe")
	var t trace.Target
	fs.IntVar(&t.PID, "pid", 0, "host PID")
	fs.StringVar(&t.Layer, "layer", "driver", "driver, ofi-mr, both-mr, ofi, both")
	seconds := fs.Int("seconds", 10, "capture time")
	o := &output{}
	fs.BoolVar(&o.errorsOnly, "errors", false, "only errors and retries")
	fs.Uint64Var(&o.min, "min-bytes", 0, "minimum request size")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected extcap arguments")
	}
	if *interfaces {
		fmt.Fprintf(dst, "extcap {version=%s}{display=efadump events}\n", version.Current)
		fmt.Fprintln(dst, "interface {value=efadump-demo}{display=efadump - Demo events (synthetic)}")
		if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
			fmt.Fprintln(dst, "interface {value=efadump-live}{display=efadump - Live EFA events (host PID)}")
		}
		return nil
	}
	if *name != "efadump-demo" && *name != "efadump-live" {
		return errors.New("unknown efadump interface")
	}
	if *dlts {
		fmt.Fprintf(dst, "dlt {number=%d}{name=WIRESHARK_UPPER_PDU}{display=Wireshark Exported PDU}\n", linkExportedPDU)
		return nil
	}
	if *config {
		if *name == "efadump-live" {
			fmt.Fprint(dst, extcapConfig)
		}
		return nil
	}
	if !*start || *fifo == "" {
		return errors.New("capture requires a FIFO")
	}
	if strings.TrimSpace(*filter) != "" {
		return errors.New("use Wireshark display filters, capture expressions are unsupported")
	}
	if *name == "efadump-live" {
		if *seconds < 1 || *seconds > 3600 || t.PID < 1 || t.PID > 1<<31-1 {
			return errors.New("live capture requires a valid host PID and 1-3600 seconds")
		}
		if err := selectExtcapLayer(&t); err != nil {
			return err
		}
	}
	f, err := openFIFO(ctx, *fifo)
	if err != nil {
		return err
	}
	defer f.Close()
	o.dst = f
	var diagnostics bytes.Buffer // normal stderr output would flag an extcap failure
	err = withCapture("-", o, func() error {
		if *name == "efadump-demo" {
			return trace.Demo(o.emit)
		}
		return trace.Live(ctx, t, time.Duration(*seconds)*time.Second, o.emit, &diagnostics)
	})
	if errors.Is(err, unix.EPIPE) || errors.Is(err, context.Canceled) {
		return nil
	}
	if err != nil {
		fmt.Fprint(log, diagnostics.String())
	}
	return err
}
