// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/changhyuni/efadump/internal/trace"
)

func TestHookAllowlist(t *testing.T) {
	const input = `private application message secret_007
libfabric:8:1750000000::sockets:ep_data:trace_send():67<trace> buf 0xaaaa len 17 addr 1
libfabric:7:1750000000::efa:domain:trace_mr_regattr():100<trace> mr 0xaaaa len 128 flags 0x0
fi_mr_attr:
    mr_iov: 0xaaaa
    access: [ FI_REMOTE_READ, FI_REMOTE_WRITE ]
    requested_key: 0xabcd
    iface: FI_HMEM_CUDA
libfabric:7:1750000001::efa:ep_data:trace_writedata():81<trace> buf 0xaaaa len 64 addr 1 raddr 987654321 key 0xabcd ctx 0xbbbb
libfabric:7:1750000001::efa:cq:trace_cq_read():100<trace> ctx 0xbbbb flags 0x400 len 32
libfabric:7:1750000001::efa:cq:trace_cq_readerr():101<trace> ctx 0xaaaa flags 0x400, len 32 buf 0xaaaa err 5 (secret_007) prov_errno 22 (secret_007)
libfabric:8:1750000002::efa:ep_data:trace_send():41<trace> buf 0xaaaa len 999 addr 2
libfabric:7:1750000002::efa:domain:trace_mr_regattr():101<trace> mr 0xaaaa len 987654321 flags 0x10000000000
`
	var b bytes.Buffer
	o := &output{dst: &b, json: true}
	if err := hook(strings.NewReader(input), o, "efa", 7); err != nil {
		t.Fatal(err)
	}
	if o.shown != 5 || o.failed != 1 || o.partial != 1 {
		t.Fatalf("counts: %+v", o)
	}
	for _, s := range []string{"secret", "0x", "987654321", "requested_key", "raddr", "sockets", "999", "ctx"} {
		if strings.Contains(b.String(), s) {
			t.Errorf("unexpected value %q in %s", s, b.String())
		}
	}
	var got []trace.Event
	d := json.NewDecoder(&b)
	for d.More() {
		var e trace.Event
		if err := d.Decode(&e); err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	if got[0].HMEM != "CUDA" || got[0].Remote != "RW" || got[1].Op != "WRITE" || *got[1].Bytes != 64 ||
		got[2].Status != "completion" || got[3].CQErr != 5 || got[3].ProvErr != 22 || !got[4].DMABuf || got[4].Bytes != nil {
		t.Fatalf("%+v", got)
	}
}

func TestHookFailsClosed(t *testing.T) {
	for _, s := range []string{"", "private data", strings.Repeat("k", 1<<20+1),
		"libfabric:1:1750000000::efa:ep_data:trace_unknown():41<trace> buf 0x1 len 20"} {
		if err := hook(strings.NewReader(s), &output{dst: io.Discard}, "efa", 0); err == nil {
			t.Error("accepted invalid input")
		}
	}
}
