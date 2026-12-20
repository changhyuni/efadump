// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func buildPlugin(t *testing.T, dir, source string) string {
	t.Helper()
	path := filepath.Join(dir, "libnccl-net-aws-ofi.so")
	cmd := exec.Command("cc", "-x", "c", "-shared", "-fPIC", "-o", path, "-")
	cmd.Stdin = strings.NewReader(source)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	return path
}

func TestNCCLPluginDoctor(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private-image")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	lib := buildPlugin(t, root, `
		int ncclNetPlugin_v10;
		__attribute__((weak)) int ncclNetPlugin_v8;
		__attribute__((visibility("hidden"))) int ncclNetPlugin_v7;
		int ncclCollNetPlugin_v6;
		int ncclNetPlugin_v4_extra;
		int ncclNetPlugin_v5(void){return 0;}
		extern int ncclNetPlugin_v3;
		int *reference = &ncclNetPlugin_v3;
		__attribute__((constructor)) static void never_load(void) { __builtin_trap(); }
	`)
	alias := t.TempDir()
	if err := os.Symlink(lib, filepath.Join(alias, "libnccl-net.so")); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "libnccl-net.so"), []byte("another file"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ net, selector, paths, mode, lookup, finding string }{
		{"", "", root, "default", "unverified", "net_plugin_unverified"},
		{"", "aws-ofi", root, "named", "matched", "net_plugin_candidate"},
		{"", "libnccl-net-aws-ofi.so", root, "named", "matched", "net_plugin_candidate"},
		{"", lib, "", "absolute", "matched", "net_plugin_candidate"},
		{"", "", alias, "default", "matched", "net_plugin_candidate"},
		{"", "", other + ":" + alias, "default", "different_file", "net_plugin_different_file"},
		{"", "", alias + ":" + other, "default", "matched", "net_plugin_candidate"},
		{"", "", root + ";" + alias, "default", "matched", "net_plugin_candidate"},
		{"", "", ":$ORIGIN:" + alias, "default", "unverified", "net_plugin_unverified"},
		{"", "../private-image.so", root, "custom", "unverified", "net_plugin_unverified"},
		{"", "aws-ofi,other", root, "custom", "unverified", "net_plugin_unverified"},
		{"", "none", alias, "disabled", "unverified", "plugin_disabled"},
		{"sOcKet", "aws-ofi", root, "named", "matched", "socket_forced"},
	} {
		t.Setenv("NCCL_NET", tc.net)
		t.Setenv("NCCL_NET_PLUGIN", tc.selector)
		t.Setenv("LD_LIBRARY_PATH", tc.paths)
		out, log := cli(t, nil, "doctor", "--nccl-plugin", lib, "--json")
		var r pluginReport
		if json.Unmarshal([]byte(out), &r) != nil || r.Schema != "efadump/nccl-plugin/1" || !slices.Equal(r.ABIs, []int{8, 10}) ||
			r.Finding != tc.finding || r.Selector != tc.mode || r.Lookup != tc.lookup || r.SocketForced != (tc.net != "") {
			t.Fatal(tc, out)
		}
		human, _ := cli(t, nil, "doctor", "--nccl-plugin", lib)
		if !strings.Contains(human, r.Finding) || strings.Contains(out+human+log, root) || strings.Contains(out+human+log, "private-image") {
			t.Fatal(human, out)
		}
	}
}

func TestNCCLPluginDoctorRejectsWrongFileAndFlags(t *testing.T) {
	t.Setenv("NCCL_NET", "")
	t.Setenv("NCCL_NET_PLUGIN", "")
	path := buildPlugin(t, t.TempDir(), "int ncclCollNetPlugin_v9;")
	out, _ := cli(t, nil, "doctor", "--nccl-plugin", path)
	if !strings.Contains(out, "net_plugin_no_exports") {
		t.Fatal(out)
	}
	for _, args := range [][]string{
		{""}, {"private-absent"}, {"."}, {"README.md"}, {path, "--pid", "0"}, {path, "--lib", path}, {path, "--symbols", "private-debug"}, {path, "--expect-fabric", "efa"},
	} {
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), append([]string{"doctor", "--nccl-plugin"}, args...), nil, &stdout, &stderr)
		if err == nil || stdout.Len() != 0 || strings.Contains(err.Error()+stderr.String(), "private") {
			t.Fatal(err, stdout.String())
		}
	}
}
