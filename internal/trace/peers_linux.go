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
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func peerSpec(pid uint32, show bool) (*ebpf.CollectionSpec, error) {
	if pid == 0 || pid > 1<<31-1 {
		return nil, errors.New("invalid peer target PID")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(peerObject))
	if err != nil {
		return nil, err
	}
	var addresses uint32
	if show {
		addresses = 1
	}
	for k, v := range map[string]uint32{"target_pid": pid, "show_addresses": addresses} {
		if spec.Variables[k] == nil {
			return nil, fmt.Errorf("missing BPF variable %s", k)
		}
		if err := spec.Variables[k].Set(v); err != nil {
			return nil, err
		}
	}
	return spec, nil
}

// The cookie numbers match enum operation in bpf/peers.bpf.c. Observe
// destroys first so a successful create can be tracked through a fast close.
func attachPeers(ls *links, c *ebpf.Collection) error {
	for _, p := range []struct {
		name   string
		cookie uint64
	}{
		{"efa_destroy_ah", 2}, {"efa_destroy_qp", 4},
		{"efa_create_ah", 1}, {"efa_create_qp", 3},
	} {
		opts := &link.KprobeOptions{Cookie: p.cookie}
		ret, err := link.Kretprobe(p.name, c.Programs["peer_leave"], opts)
		if err == nil {
			*ls = append(*ls, ret)
			var in link.Link
			in, err = link.Kprobe(p.name, c.Programs["peer_enter"], opts)
			if err == nil {
				*ls = append(*ls, in)
			}
		}
		if err != nil {
			return fmt.Errorf("attach %s (check EFA module and BPF privileges): %w", p.name, err)
		}
	}
	return nil
}

func livePeers(ctx context.Context, t Target, d time.Duration, show bool, emit func(peerEvent) error, log io.Writer) error {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return fmt.Errorf("peers requires kernel BTF with RDMA types: %w", err)
	}
	targets, err := t.selectTargets(ctx, "/proc")
	if err != nil {
		return err
	}
	run := func(ctx context.Context, one Target, d time.Duration, send func(peerEvent) error, log io.Writer) error {
		if err := checkPID(one.PID); err != nil {
			return err
		}
		fd, err := unix.PidfdOpen(one.PID, 0)
		if err != nil {
			return fmt.Errorf("open pidfd: %w", err)
		}
		defer unix.Close(fd)
		spec, err := peerSpec(uint32(one.PID), show)
		if err != nil {
			return err
		}
		var seen bool
		handle := func(raw []byte, boot time.Time) error {
			e, err := decodePeer(raw, boot, uint32(one.PID), show)
			if err != nil {
				return err
			}
			seen = true
			return send(e)
		}
		if err := stream(ctx, one, fd, d, spec, attachPeers, handle, log); err != nil {
			return err
		}
		if !seen {
			fmt.Fprintf(log, "pid=%d no successful AH or QP changes observed. Attach before EFA initialization.\n", one.PID)
		}
		return nil
	}
	return runTargets(ctx, targets, d, emit, log, run)
}
