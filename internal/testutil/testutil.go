// SPDX-License-Identifier: BSD-2-Clause
// Package testutil shares synthetic inputs and executable checks across packages.
package testutil

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Example reads one checked-in fixture from a package test.
func Example(t *testing.T, dir, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", dir, file))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Run checks a successful command and returns stdout and stderr separately.
func Run(t *testing.T, cmd func(context.Context, []string, io.Reader, io.Writer, io.Writer) error, in []byte, args ...string) (string, string) {
	t.Helper()
	var out, log bytes.Buffer
	if err := cmd(context.Background(), args, bytes.NewReader(in), &out, &log); err != nil {
		t.Fatalf("%s: %v\n%s", args, err, log.String())
	}
	return out.String(), log.String()
}

// BuildPlugin compiles a test library with a controlled set of symbols.
func BuildPlugin(t *testing.T, dir, source string) string {
	t.Helper()
	path := filepath.Join(dir, "libnccl-net-aws-ofi.so")
	cmd := exec.Command("cc", "-x", "c", "-shared", "-fPIC", "-o", path, "-")
	cmd.Stdin = strings.NewReader(source)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	return path
}
