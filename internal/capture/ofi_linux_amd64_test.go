// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/changhyuni/efadump/internal/trace"
)

func TestOFIWarningBeforeRankDiscovery(t *testing.T) {
	// Cancel before /proc enumeration. No target or BPF privileges are needed.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	const group = "--comm all_reduce_perf --pod-uid 12345678-abcd-4321-a123-123456789abc --expect-pids 8 --wait -w - "
	var header bytes.Buffer
	if err := (&captureWriter{dst: &header}).header(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ args, warning string }{
		{"-i both", "full OFI tracing"},
		{"-i ofi", "full OFI tracing"},
		{"-i both --mr-summary", "full OFI tracing"},
		{"-i both bytes > 4096", "full OFI tracing"},
		{"-i ofi --ofi-ops mr,write", "OFI data probes"},
		{"-i both write or read", "OFI data probes"},
		{"-i driver", ""},
		{"-i both --ofi-ops mr", ""},
		{"-i both --ofi-ops mr,write mr", ""},
		{"-i ofi op = MR", ""},
		{"-i both mr", ""},
		{"-i both source=driver", ""},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var out, log bytes.Buffer
			err := run(ctx, strings.Fields(group+tc.args), nil, &out, &log)
			if !errors.Is(err, context.Canceled) || !bytes.Equal(out.Bytes(), header.Bytes()) {
				t.Fatalf("expected cancellation and a clean pcapng header, got %v and %d bytes", err, out.Len())
			}
			diag := log.String()
			if tc.warning == "" {
				if strings.Contains(diag, "warning:") {
					t.Fatal(diag)
				}
				return
			}
			if !strings.HasPrefix(diag, "warning: "+tc.warning) || strings.Count(diag, "warning:") != 1 ||
				!strings.Contains(diag, "drop trace events") || !strings.Contains(diag, "--ofi-ops mr") {
				t.Fatal(diag)
			}
		})
	}
}

func TestExtcapOFILayers(t *testing.T) {
	var config bytes.Buffer
	if err := run(context.Background(), []string{"--extcap-config", "--extcap-interface", "efadump-live"}, nil, &config, io.Discard); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		choice, layer string
		data          bool
	}{
		{"driver", "driver", false},
		{"ofi-mr", "ofi", false},
		{"both-mr", "both", false},
		{"ofi", "ofi", true},
		{"both", "both", true},
	} {
		_, line, found := strings.Cut(config.String(), "{value="+tc.choice+"}")
		line, _, _ = strings.Cut(line, "\n")
		if !found || strings.Contains(line, "high overhead") != tc.data || strings.Contains(line, "{default=true}") != (tc.choice == "driver") {
			t.Fatalf("unexpected selector for %s: %s", tc.choice, line)
		}
		target := trace.Target{PID: 1, Layer: tc.choice}
		if err := selectExtcapLayer(&target); err != nil || target.Layer != tc.layer {
			t.Fatal(tc.choice, target.Layer, err)
		}
		var log bytes.Buffer
		if err := trace.Live(ctx, target, 0, nil, &log); !errors.Is(err, context.Canceled) || strings.Contains(log.String(), "warning:") != tc.data {
			t.Fatal(tc.choice, err, log.String())
		}
	}
	if err := selectExtcapLayer(&trace.Target{Layer: "unknown"}); err == nil {
		t.Fatal("accepted unknown trace layer")
	}
}
