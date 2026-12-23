// SPDX-License-Identifier: BSD-2-Clause
package ec2

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/changhyuni/efadump/internal/testutil"
)

const instances = "i-00000001,i-00000002"

// All invocations in these tests use this isolated stub, including failures.
// The stub checks the complete argv and fails on any other operation.
func fakeAWS(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("CALLS", filepath.Join(dir, "calls"))
	t.Setenv("MODE", "")
	const stub = `#!/bin/sh
set -eu
printf '%s\n' "$2" >> "$CALLS"
echo "private CLI stderr sg-00000001" >&2
case "$*" in
    'ec2 describe-network-interfaces --output json --no-cli-pager --no-cli-auto-prompt --filters Name=attachment.instance-id,Values=i-00000001,i-00000002 Name=interface-type,Values=efa,efa-only')
        case "$MODE" in
            wrong-worker) /bin/sed 's/i-00000002/i-00000003/g' ../../examples/efa-connect/interfaces.json ;;
            bad-interface) /bin/sed 's/eni-00000001/private/g' ../../examples/efa-connect/interfaces.json ;;
            bad-group) /bin/sed 's/sg-00000001/--input/g' ../../examples/efa-connect/interfaces.json ;;
            no-interfaces) echo '{"NetworkInterfaces":[]}' ;;
            *) /bin/cat ../../examples/efa-connect/interfaces.json ;;
        esac ;;
    'ec2 describe-security-groups --output json --no-cli-pager --no-cli-auto-prompt --group-ids sg-00000001')
        /bin/cat ../../examples/efa-connect/before.json
        if [ "$MODE" = fail ]; then exit 3; fi ;;
    *) exit 10 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "aws"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "calls")
}

func TestEC2ScopedReadOnly(t *testing.T) {
	calls := fakeAWS(t)
	out, log := testutil.Run(t, Explain, []byte("unused"), "--instances", instances, "--json")
	var report groupReport
	if err := json.Unmarshal([]byte(out), &report); err != nil || report.Finding != "missing_self_rules" || log != "" ||
		strings.Contains(out, "sg-") || strings.Contains(out, "i-0000000") {
		t.Fatal(err, out, log)
	}
	actual, err := os.ReadFile(calls)
	if err != nil || string(actual) != "describe-network-interfaces\ndescribe-security-groups\n" {
		t.Fatal(err, string(actual))
	}
}

func TestEC2LookupStopsOnBadInput(t *testing.T) {
	for _, mode := range []string{"wrong-worker", "bad-group", "bad-interface", "no-interfaces", "fail"} {
		t.Run(mode, func(t *testing.T) {
			calls := fakeAWS(t)
			t.Setenv("MODE", mode)
			var out, log bytes.Buffer
			err := Explain(context.Background(), []string{"--instances", instances}, strings.NewReader(""), &out, &log)
			if err == nil || out.Len() != 0 || log.Len() != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal(err, out.String(), log.String())
			}
			actual, err := os.ReadFile(calls)
			want := "describe-network-interfaces\n"
			if mode == "fail" {
				want += "describe-security-groups\n"
			}
			if err != nil || string(actual) != want {
				t.Fatal(err, string(actual))
			}
		})
	}
}

func TestOfflineDoesNotInvokeAWS(t *testing.T) {
	calls := fakeAWS(t)
	for _, args := range [][]string{
		{"--instances", instances, "--interfaces", "some-file"},
		{"--interfaces", groupFixture + "interfaces.json", "--show-ids"},
		{"--instances", "i-00000001,i-00000001"},
		{"--instances", "i-00000001,all"},
		{"--instances", "i-00000001,i-00000002,i-00000003"},
		{"--instances", "i-00000001,--filters"},
	} {
		var out, log bytes.Buffer
		err := Explain(context.Background(), args, strings.NewReader(""), &out, &log)
		if err == nil || out.Len() != 0 {
			t.Fatalf("unexpected lookup for %v", args)
		}
	}
	data, err := os.ReadFile(groupFixture + "after.json")
	if err != nil {
		t.Fatal(err)
	}
	testutil.Run(t, Explain, data, "--interfaces", groupFixture+"interfaces.json")
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatalf("unexpected AWS invocation: %v", err)
	}
}

func TestEC2ExplicitIDs(t *testing.T) {
	fakeAWS(t)
	args := []string{"--instances", instances, "--show-ids"}
	human, _ := testutil.Run(t, Explain, nil, args...)
	result, _ := testutil.Run(t, Explain, nil, append(args, "--json")...)
	for _, out := range []string{human, result} {
		for _, id := range []string{"eni-00000001", "eni-00000002", "sg-00000001"} {
			if !strings.Contains(out, id) {
				t.Errorf("missing requested ID %s", id)
			}
		}
		if strings.Contains(out, "0.0.0.0") || strings.Contains(out, "private") {
			t.Fatal("raw EC2 data in output")
		}
	}
}

func TestEC2MissingCLI(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var out, log bytes.Buffer
	err := Explain(context.Background(), []string{"--instances", instances}, strings.NewReader(""), &out, &log)
	if err == nil || !strings.Contains(err.Error(), "AWS CLI v2") || !strings.Contains(err.Error(), "--interfaces") ||
		strings.Contains(err.Error(), instances) || out.Len() != 0 || log.Len() != 0 {
		t.Fatal(err, out.String(), log.String())
	}
}
