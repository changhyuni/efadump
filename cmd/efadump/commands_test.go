// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"

	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/changhyuni/efadump/internal/testutil"
	"github.com/changhyuni/efadump/internal/version"
)

func TestCLI(t *testing.T) {
	for _, args := range [][]string{{"trace"}, {"trace", "--pid", "-1"}, {"trace", "--layer", "invalid", "--pid", "1"}, {"counters", "--device", "../any"}, {"hook", "--provider", "any"}, {"doctor", "--symbols", "alone"}, {"demo", "unexpected"}} {
		if err := run(context.Background(), args, strings.NewReader(""), io.Discard, io.Discard); err == nil {
			t.Fatal(args)
		}
	}
	var b bytes.Buffer
	err := run(context.Background(), []string{"demo", "--errors", "--min-bytes", "9999999", "--json"}, strings.NewReader(""), &b, io.Discard)
	if err != nil || strings.Count(b.String(), "\n") != 1 || !strings.Contains(b.String(), `"synthetic":true`) || !strings.Contains(b.String(), "retry") {
		t.Fatal(err, b.String())
	}
}

func TestCommandRouting(t *testing.T) {
	for _, tc := range []struct{ args, want string }{
		{"--help", "efadump explain placement"},
		{"--version", "efadump " + version.Current},
		{"devices --demo", "PORT_COUNTERS"},
		{"topology --demo", "DEMO (synthetic)"},
		{"explain --help", "efadump explain security-groups"},
		{"explain nccl --help", "efadump explain nccl"},
		{"explain placement --help", "efadump explain placement"},
		{"explain security-groups --help", "efadump explain security-groups"},
		{"--extcap-interfaces", "version=" + version.Current},
		{"demo --help", "efadump explain nccl"},
		{"-i demo --count", "6"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			out, log := testutil.Run(t, run, nil, strings.Fields(tc.args)...)
			if !strings.Contains(out+log, tc.want) {
				t.Fatalf("%q missing in %q", tc.want, out+log)
			}
		})
	}
}

func TestOfflineNCCLDoesNotInvokeAWS(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	path := filepath.Join(dir, "called")
	t.Setenv("CALLS", path)
	if err := os.WriteFile(filepath.Join(dir, "aws"), []byte("#!/bin/sh\n: > \"$CALLS\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	testutil.Run(t, run, testutil.Example(t, "efa-connect", "nccl.txt"), "explain", "nccl")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("unexpected AWS invocation")
	}
}

func TestDoctorJSON(t *testing.T) {
	out, _ := testutil.Run(t, run, nil, "doctor", "--json")
	var r struct {
		Schema        string                     `json:"schema"`
		ProviderState string                     `json:"provider_state"`
		Families      map[string]json.RawMessage `json:"families"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Schema != "efadump/doctor/1" ||
		r.ProviderState != "not_requested" || r.Families != nil || strings.Contains(out, "/sys/") {
		t.Fatal(err, out)
	}
	for _, args := range [][]string{
		{"--expect-fabric", "efa"}, {"--expect-fabric", "auto", "--pid", "1"}, {"--symbols", "only.debug"},
	} {
		if err := run(context.Background(), append([]string{"doctor"}, args...), nil, io.Discard, io.Discard); err == nil {
			t.Fatal("accepted", args)
		}
	}
	// The test binary has no libfabric dependency. PID-only checks are
	// advisory unless a fabric is explicitly required.
	pid := strconv.Itoa(os.Getpid())
	out, _ = testutil.Run(t, run, nil, "doctor", "--pid", pid, "--json")
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.ProviderState != "unresolved" || strings.Contains(out, "/proc/") {
		t.Fatal(err, out)
	}
}

func TestNCCLPluginDoctorRejectsWrongFileAndFlags(t *testing.T) {
	t.Setenv("NCCL_NET", "")
	t.Setenv("NCCL_NET_PLUGIN", "")
	path := testutil.BuildPlugin(t, t.TempDir(), "int ncclCollNetPlugin_v9;")
	out, _ := testutil.Run(t, run, nil, "doctor", "--nccl-plugin", path)
	if !strings.Contains(out, "net_plugin_no_exports") {
		t.Fatal(out)
	}
	for _, args := range [][]string{
		{""}, {"private-absent"}, {"."}, {"../../README.md"}, {path, "--pid", "0"}, {path, "--lib", path}, {path, "--symbols", "private-debug"}, {path, "--expect-fabric", "efa"},
	} {
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), append([]string{"doctor", "--nccl-plugin"}, args...), nil, &stdout, &stderr)
		if err == nil || stdout.Len() != 0 || strings.Contains(err.Error()+stderr.String(), "private") {
			t.Fatal(err, stdout.String())
		}
	}
}
