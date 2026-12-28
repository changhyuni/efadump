// SPDX-License-Identifier: BSD-2-Clause
package trace

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPeerDemo(t *testing.T) {
	ctx := context.Background()
	for _, args := range [][]string{{"--demo"}, {"--demo", "--json"}} {
		var dst bytes.Buffer
		if err := Peers(ctx, args, &dst, io.Discard); err != nil {
			t.Fatal(err)
		}
		out := dst.String()
		if strings.Count(out, "\n") != 4 || strings.Count(out, "rdmap0s0") != 4 || strings.Count(out, "synthetic") != 4 {
			t.Fatal(out)
		}
		for _, field := range []string{"gid", "mac_candidate", "local_qpn", "fe80", "02:00:", "eni-", "instance", "rkey", "lkey"} {
			if strings.Contains(out, field) {
				t.Fatalf("unexpected %s in %s", field, out)
			}
		}
	}
	path := filepath.Join(t.TempDir(), "interfaces.json")
	const doc = `{"NetworkInterfaces":[{"InterfaceType":"efa","NetworkInterfaceId":"eni-00000001","MacAddress":"02:00:00:00:00:01","Attachment":{"InstanceId":"i-00000001","Status":"attached","NetworkCardIndex":0},"Description":"private"}]}`
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--demo", "--show-addresses", "--interfaces", path}
	var dst bytes.Buffer
	if err := Peers(ctx, args, &dst, io.Discard); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dst.String(), "private") || strings.Count(dst.String(), "network_card_index=0") != 2 || strings.Count(dst.String(), "local_qpn=42") != 2 {
		t.Fatal(dst.String())
	}
	dst.Reset()
	if err := Peers(ctx, append(args, "--json"), &dst, io.Discard); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&dst)
	for i, id := range []uint64{1, 2, 2, 1} {
		var e peerEvent
		if err := dec.Decode(&e); err != nil || e.ID != id || !e.Synthetic || (e.Action == "create") != (i < 2) {
			t.Fatal(err, e)
		}
		if id == 1 {
			if e.Kind != "qp" || e.QPN == nil || *e.QPN != 42 || e.GID != "" || e.Interface != nil {
				t.Fatal(e)
			}
		} else if e.Kind != "ah" || e.QPN != nil || e.GID != "fe80::ff:fe00:1" || e.Interface == nil || e.Interface.ENI != "eni-00000001" {
			t.Fatal(e)
		}
	}
}

func TestPeerCommandRejects(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--demo", "--pid", "42"}, {"--demo", "--interfaces", "private"},
		{"--comm", "job", "--pod-uid", ""}, {"--pid", "1", "--pid", "1"},
		{"--pid", "1", "--duration", "-1s"}, {"--pid", "1", "--wait"},
		{"--comm", "job", "--expect-pids", "8"}, {"--demo", "--json", "extra"},
		{"--demo", "--show-addresses", "--interfaces", "private"},
	} {
		var dst bytes.Buffer
		err := Peers(context.Background(), args, &dst, io.Discard)
		if err == nil || dst.Len() != 0 || strings.Contains(err.Error(), "private") {
			t.Fatal(args, err, dst.String())
		}
	}
}

func TestPeerWire(t *testing.T) {
	var b [112]byte
	b[8], b[12] = 3, 2
	b[88], b[108] = 0xfe, 1
	e, err := decodePeer(b[:], time.Time{}, 3, true)
	if err != nil || !e.Unmatched || e.Action != "destroy" || e.GID != "" {
		t.Fatal(e, err)
	}
	b[12] = 1
	if _, err := decodePeer(b[:], time.Time{}, 3, true); err == nil {
		t.Fatal("create without ID")
	}
	binary.LittleEndian.PutUint64(b[16:], 11)
	copy(b[24:], "bad\nname")
	e, err = decodePeer(b[:], time.Time{}, 3, false)
	if err != nil || e.Device != "" || e.GID != "" || e.QPN != nil {
		t.Fatal(e, err)
	}
	for _, raw := range [][]byte{b[:111], make([]byte, 112)} {
		if _, err := decodePeer(raw, time.Time{}, 3, true); err == nil {
			t.Fatal("unexpected record")
		}
	}
	b[12] = 5
	if _, err := decodePeer(b[:], time.Time{}, 3, true); err == nil {
		t.Fatal("unexpected operation")
	}
}
