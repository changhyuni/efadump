// SPDX-License-Identifier: BSD-2-Clause
//go:build linux && amd64

package trace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

func loadSpec(pid uint32, driver, ofi bool) (*ebpf.CollectionSpec, error) {
	if pid == 0 || pid > 1<<31-1 || (!driver && !ofi) {
		return nil, errors.New("invalid PID or empty probe set")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	if !driver {
		delete(spec.Programs, "k_enter")
		delete(spec.Programs, "k_leave")
	}
	if !ofi {
		delete(spec.Programs, "u_enter")
		delete(spec.Programs, "u_leave")
	}
	p := spec.Variables["target_pid"]
	if p == nil {
		return nil, errors.New("missing BPF target_pid")
	}
	if err := p.Set(pid); err != nil {
		return nil, err
	}
	return spec, nil
}

type links []link.Link

func (ls *links) close() {
	for i := len(*ls) - 1; i >= 0; i-- {
		(*ls)[i].Close()
	}
	*ls = nil
}

func (ls *links) driver(c *ebpf.Collection, log io.Writer) error {
	for _, p := range driverProbes {
		opts := &link.KprobeOptions{Cookie: p.cookie}
		out, err := link.Kretprobe(p.name, c.Programs["k_leave"], opts)
		if err == nil {
			var in link.Link
			in, err = link.Kprobe(p.name, c.Programs["k_enter"], opts)
			if err == nil {
				*ls = append(*ls, out, in)
				fmt.Fprintln(log, "driver attached", p.name)
				continue
			}
			out.Close()
		}
		if p.cookie != opDMA {
			return fmt.Errorf("attach %s (check EFA module and BPF privileges): %w", p.name, err)
		}
		fmt.Fprintf(log, "warning: no DMA-BUF driver coverage: %v\n", err)
	}
	return nil
}

// Match enum phase in trace.bpf.c. The zero value covers initial attachment.
const (
	ofiAttaching uint32 = iota
	ofiActive
	ofiDetaching
)

// Links close in reverse order. Mark the start of teardown before removing
// the entry link, including on cancellation, output errors and capture limits.
type ofiEntry struct {
	link.Link
	phase *ebpf.Variable
}

func (e ofiEntry) Close() error {
	return errors.Join(e.phase.Set(ofiDetaching), e.Link.Close())
}

func (ls *links) provider(c *ebpf.Collection, pid int, image providerImage, ps []probe, log io.Writer) error {
	phase := c.Variables["ofi_phase"]
	if phase == nil || phase.ReadOnly() {
		return errors.New("missing writable BPF ofi_phase")
	}
	ex, err := link.OpenExecutable(image.path)
	if err != nil {
		return err
	}
	opts := &link.UprobeMultiOptions{PID: uint32(pid)}
	for _, p := range ps {
		opts.Addresses = append(opts.Addresses, p.offset)
		opts.Cookies = append(opts.Cookies, p.cookie)
	}
	// Entry first would leave stale frames for calls returning before the
	// return link is ready. Keep the return link around the entire pair.
	out, err := ex.UretprobeMulti(nil, c.Programs["u_leave"], opts)
	if err != nil {
		return fmt.Errorf("uretprobe.multi (requires kernel support, typically Linux 6.6+): %w", err)
	}
	*ls = append(*ls, out)
	in, err := ex.UprobeMulti(nil, c.Programs["u_enter"], opts)
	if err != nil {
		return fmt.Errorf("uprobe.multi: %w", err)
	}
	*ls = append(*ls, ofiEntry{in, phase})
	if err := phase.Set(ofiActive); err != nil {
		return fmt.Errorf("activate OFI diagnostics: %w", err)
	}
	logProvider(log, pid, image, ps)
	return nil
}

func logProvider(log io.Writer, pid int, image providerImage, ps []probe) {
	fmt.Fprintf(log, "OFI image=%q probes=%d pid=%d:", image.name, len(ps), pid)
	for _, p := range ps {
		fmt.Fprintf(log, " %s", p.name)
	}
	fmt.Fprintln(log)
}

// Keep the common issue slots in the same order for driver and peer traces.
func issueLabels(ofi bool) []string {
	labels := []string{"ring_dropped", "map_failures", "orphan_exits", "bad_metadata", "stale_calls"}
	if ofi {
		labels = append(labels, "ofi_attach_orphans", "ofi_detach_orphans")
	}
	return labels
}

func reportIssues(c *ebpf.Collection, log io.Writer, pid int) {
	m := c.Maps["issues"]
	var line strings.Builder
	for i, label := range issueLabels(c.Programs["u_leave"] != nil) {
		var cpus []uint64
		if err := m.Lookup(uint32(i), &cpus); err != nil {
			fmt.Fprintf(&line, "%s=unknown ", label)
			continue
		}
		var n uint64
		for _, v := range cpus {
			n += v
		}
		fmt.Fprintf(&line, "%s=%d ", label, n)
	}
	fmt.Fprintf(log, "%spid=%d\n", line.String(), pid)
}

func exited(fd int) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	if errors.Is(err, unix.EINTR) {
		return false, nil
	}
	return n > 0, err
}

func loadError(err error, verbose bool) error {
	var verifier *ebpf.VerifierError
	if errors.As(err, &verifier) {
		if verbose {
			return fmt.Errorf("load BPF programs: %+v", verifier)
		}
		return fmt.Errorf("load BPF programs (use -vv for the verifier log): %w", err)
	}
	return fmt.Errorf("load BPF programs (check kernel capabilities and probe support): %w", err)
}

func liveOne(ctx context.Context, t Target, duration time.Duration, emit func(Event) error, log io.Writer) error {
	if err := checkPID(t.PID); err != nil {
		return err
	}
	if duration < 0 {
		return errors.New("duration must be nonnegative")
	}
	driver := t.Layer == "driver" || t.Layer == "both"
	ofi := t.Layer == "ofi" || t.Layer == "both"
	if !driver && !ofi {
		return errors.New("choose --layer driver, ofi, or both")
	}
	if !ofi && (t.Lib != "" || t.Symbols != "") {
		return errors.New("select --layer ofi or both to use --lib or --symbols")
	}
	fd, err := unix.PidfdOpen(t.PID, 0)
	if err != nil {
		return fmt.Errorf("open pidfd: %w", err)
	}
	defer unix.Close(fd)
	if err := t.recheck("/proc"); err != nil {
		return err
	}
	// Driver tracing also works without libfabric. Preserve an observation
	// at attach time in case the target exits before a quiet window ends.
	var noLibrary bool
	if !ofi {
		_, err := mappedLibrary(t.PID, "")
		noLibrary = errors.Is(err, errUnmapped)
	}
	var ps []probe
	var image providerImage
	if ofi {
		mapped, err := mappedLibrary(t.PID, t.Lib)
		if err != nil {
			return err
		}
		file, err := os.Open(mapped.path)
		if err != nil {
			return err
		}
		defer file.Close()
		// Pin the selected inode across ELF inspection and both attachments.
		image, err = mappedLibrary(t.PID, fmt.Sprintf("/proc/self/fd/%d", file.Fd()))
		if err != nil {
			return err
		}
		inspection, err := image.inspect(t.Symbols)
		if err != nil {
			return err
		}
		available := len(inspection.probes)
		ps = t.selectProbes(inspection.probes)
		fmt.Fprintf(log, "OFI pid=%d symbol_source=%s\n", t.PID, inspection.source)
		if len(ps) == 0 && available != 0 {
			return fmt.Errorf("no OFI symbols for selected operations %s, check doctor and --symbols", strings.Join(t.ofiOps, ","))
		}
		if len(ps) > 0 && len(ps) < available {
			fmt.Fprintf(log, "OFI pid=%d selected=%d available=%d operations=%s\n", t.PID, len(ps), available, strings.Join(t.ofiOps, ","))
		}
		if len(ps) == 0 {
			return errors.New("no supported EFA symbols in mapped image, check tracer and target build-ID files with doctor --pid, supply matching --symbols debuginfo or use the trace hook")
		}
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return fmt.Errorf("CO-RE requires kernel BTF: %w", err)
	}
	spec, err := loadSpec(uint32(t.PID), driver, ofi)
	if err != nil {
		return err
	}
	if t.BufferKiB != 0 {
		spec.Maps["events"].MaxEntries = uint32(t.BufferKiB) * 1024
	}
	attach := func(ls *links, c *ebpf.Collection) error {
		if driver {
			if err := ls.driver(c, log); err != nil {
				return err
			}
		}
		if ofi {
			return ls.provider(c, t.PID, image, ps, log)
		}
		return nil
	}
	var seen bool
	handle := func(raw []byte, boot time.Time) error {
		ev, err := decode(raw, boot, uint32(t.PID))
		if err != nil {
			return err
		}
		seen = true
		return emit(ev)
	}
	if err := stream(ctx, t, fd, duration, spec, attach, handle, log); err != nil {
		return err
	}
	if !seen {
		if noLibrary {
			if dead, pollErr := exited(fd); pollErr == nil && !dead {
				_, err := mappedLibrary(t.PID, "")
				noLibrary = errors.Is(err, errUnmapped)
			}
		}
		if noLibrary {
			fmt.Fprintf(log, "pid=%d no matching returns. No verified libfabric or EFA provider mapping at attachment. Check for Socket selection or late library loading.\n", t.PID)
		} else {
			fmt.Fprintf(log, "pid=%d No matching returns in this window. Check MR caching, provider path, timing and symbol coverage.\n", t.PID)
		}
	}
	return nil
}

// stream shares target checks, detach-before-flush semantics and loss
// reporting across the independent capture and resource collections.
func stream(ctx context.Context, t Target, fd int, duration time.Duration, spec *ebpf.CollectionSpec,
	attach func(*links, *ebpf.Collection) error, handle func([]byte, time.Time) error, log io.Writer) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		fmt.Fprintln(log, "warning: memlock:", err)
	}
	c, err := ebpf.NewCollection(spec)
	if err != nil {
		return loadError(err, t.VerboseVerifier)
	}
	defer c.Close()
	reader, err := ringbuf.NewReader(c.Maps["events"])
	if err != nil {
		return err
	}
	defer reader.Close()
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return err
	}
	boot := time.Now().UTC().Add(-time.Duration(mono.Nano()))
	if dead, err := exited(fd); err != nil || dead {
		return errors.New("target exited before attach or pidfd unavailable")
	}
	if err := t.recheck("/proc"); err != nil {
		return err
	}
	var ls links
	defer ls.close()
	if err := attach(&ls, c); err != nil {
		return err
	}
	fmt.Fprintf(log, "tracing host pid=%d layer=%s duration=%s UTC\n", t.PID, t.Layer, duration)
	done := make(chan struct{})
	stopped := make(chan struct{})
	// Detach producers before Flush, even if stdout is slow or the ring stays busy.
	go func() {
		defer close(stopped)
		var deadline <-chan time.Time
		if duration > 0 {
			timer := time.NewTimer(duration)
			defer timer.Stop()
			deadline = timer.C
		}
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
			case <-deadline:
			case <-tick.C:
				if dead, err := exited(fd); !dead && err == nil {
					continue
				}
			}
			ls.close()
			if err := reader.Flush(); err != nil {
				reader.Close()
			}
			return
		}
	}()
	defer func() { close(done); <-stopped; ls.close(); reportIssues(c, log, t.PID) }()
	var rec ringbuf.Record
	for {
		err := reader.ReadInto(&rec)
		if errors.Is(err, ringbuf.ErrFlushed) {
			break
		}
		if err != nil {
			return err
		}
		if err := handle(rec.RawSample, boot); err != nil {
			return err
		}
	}
	return nil
}
