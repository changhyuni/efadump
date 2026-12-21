// SPDX-License-Identifier: BSD-2-Clause
package nccl

import (
	"bytes"
	"encoding/json"
	"os"

	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/changhyuni/efadump/internal/testutil"
)

func TestNCCLPluginDoctor(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private-image")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	lib := testutil.BuildPlugin(t, root, `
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
		out := inspectPlugin(t, lib, true)
		var r pluginReport
		if json.Unmarshal([]byte(out), &r) != nil || r.Schema != "efadump/nccl-plugin/1" || !slices.Equal(r.ABIs, []int{8, 10}) ||
			r.Finding != tc.finding || r.Selector != tc.mode || r.Lookup != tc.lookup || r.SocketForced != (tc.net != "") {
			t.Fatal(tc, out)
		}
		human := inspectPlugin(t, lib, false)
		if !strings.Contains(human, r.Finding) || strings.Contains(out+human, root) || strings.Contains(out+human, "private-image") {
			t.Fatal(human, out)
		}
	}
}

func inspectPlugin(t *testing.T, path string, asJSON bool) string {
	t.Helper()
	var buf bytes.Buffer
	if err := CheckPlugin(path, asJSON, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}
