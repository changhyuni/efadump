// SPDX-License-Identifier: BSD-2-Clause
package ec2

import (
	"net/netip"
	"strings"
	"testing"
)

func TestCandidateMAC(t *testing.T) {
	for gid, want := range map[string]string{
		"fe80::ff:fe00:1":          "02:00:00:00:00:01",
		"fe80::211:22ff:fe33:4455": "00:11:22:33:44:55",
		"2001:db8::ff:fe00:1":      "", "fe80:1::ff:fe00:1": "",
		"fe80::ff:fd00:1": "", "fe80::1fe:fe00:1": "",
		"fe80::100:ff:fe00:1": "", "fe80::200:ff:fe00:0": "",
		"fe80::1": "", "127.0.0.1": "",
	} {
		if got := CandidateMAC(netip.MustParseAddr(gid)); got != want {
			t.Errorf("%s: got %q want %q", gid, got, want)
		}
	}
}

func TestReadPeerIndex(t *testing.T) {
	const nic = `{"InterfaceType":"efa-only","NetworkInterfaceId":"eni-00000001","MacAddress":"02:00:00:00:00:01","Attachment":{"InstanceId":"i-00000001","Status":"attached","NetworkCardIndex":0}}`
	doc := `{"NetworkInterfaces":[` + nic + `]}`
	idx, err := ReadPeerIndex(strings.NewReader(doc))
	row := idx["02:00:00:00:00:01"]
	if err != nil || row.ENI != "eni-00000001" || row.Card == nil || *row.Card != 0 {
		t.Fatal(row, err)
	}
	for _, bad := range []string{
		strings.Replace(doc, "efa-only", "interface", 1),
		strings.Replace(doc, "attached", "detaching", 1),
		strings.Replace(doc, "eni-00000001", "private", 1),
		strings.Replace(doc, "02:00:00:00:00:01", "private", 1),
		strings.Replace(doc, "]}", ","+strings.Replace(nic, "eni-00000001", "eni-00000002", 1)+"]}", 1),
		strings.Replace(doc, "]}", `],"NextToken":"private"}`, 1),
		doc + doc,
	} {
		if _, err := ReadPeerIndex(strings.NewReader(bad)); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal(err)
		}
	}
}
