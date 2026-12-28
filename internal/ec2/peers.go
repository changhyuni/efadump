// SPDX-License-Identifier: BSD-2-Clause
package ec2

import (
	"errors"
	"io"
	"net"
	"net/netip"
)

// PeerInterface identifies an attached EFA in a caller-supplied snapshot.
// Network card zero is distinct from a missing card index.
type PeerInterface struct {
	ENI      string  `json:"eni"`
	Instance string  `json:"instance"`
	Card     *uint32 `json:"network_card_index,omitempty"`
}

type PeerIndex map[string]PeerInterface

// ReadPeerIndex never contacts EC2. A MAC must identify exactly one attached
// EFA within the given inventory. Do not trust unrelated interface types.
func ReadPeerIndex(src io.Reader) (PeerIndex, error) {
	var doc struct {
		NetworkInterfaces []struct {
			NetworkInterfaceId, InterfaceType, MacAddress string
			Attachment                                    struct {
				InstanceId, Status string
				NetworkCardIndex   *uint32
			}
		}
		NextToken string
	}
	if err := readEC2Snapshot(src, &doc); err != nil {
		return nil, err
	}
	if doc.NextToken != "" {
		return nil, errors.New("expected a complete describe-network-interfaces response")
	}
	idx := make(PeerIndex)
	seen := make(map[string]bool)
	for _, n := range doc.NetworkInterfaces {
		if n.InterfaceType != "efa" && n.InterfaceType != "efa-only" {
			continue
		}
		mac, err := net.ParseMAC(n.MacAddress)
		a := n.Attachment
		if err != nil || len(mac) != 6 || !interfaceID.MatchString(n.NetworkInterfaceId) ||
			!instanceID.MatchString(a.InstanceId) || a.Status != "attached" {
			return nil, errors.New("expected attached EFA interfaces with a MAC, ENI and instance ID")
		}
		key := mac.String()
		if _, exists := idx[key]; exists || seen[n.NetworkInterfaceId] {
			return nil, errors.New("ambiguous EFA inventory, use distinct MACs and ENIs")
		}
		seen[n.NetworkInterfaceId] = true
		idx[key] = PeerInterface{n.NetworkInterfaceId, a.InstanceId, a.NetworkCardIndex}
	}
	if len(idx) == 0 {
		return nil, errors.New("no attached EFA interfaces in snapshot")
	}
	return idx, nil
}

// CandidateMAC accepts only a link-local /64 with a modified EUI-64
// identifier derived from a unicast 48-bit address (RFC 4291, Appendix A).
// The shape alone is not evidence that a specific instance owns the GID.
func CandidateMAC(gid netip.Addr) string {
	if !gid.Is6() || !gid.IsLinkLocalUnicast() {
		return ""
	}
	g := gid.As16()
	if [8]byte(g[:8]) != [8]byte{0xfe, 0x80} || g[11] != 0xff || g[12] != 0xfe || g[8]&1 != 0 {
		return ""
	}
	m := [6]byte{g[8] ^ 2, g[9], g[10], g[13], g[14], g[15]}
	if m == [6]byte{} {
		return ""
	}
	return net.HardwareAddr(m[:]).String()
}
