// SPDX-License-Identifier: BSD-2-Clause
package trace

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"time"

	"github.com/changhyuni/efadump/internal/ec2"
)

// Resource events have a separate schema. They never enter the capture
// encoder, Wireshark stream or MR pairing logic.
type peerEvent struct {
	At        time.Time          `json:"time"`
	PID       uint32             `json:"pid"`
	Device    string             `json:"device,omitempty"`
	Kind      string             `json:"kind"`
	Action    string             `json:"action"`
	ID        uint64             `json:"id,omitempty"`
	Unmatched bool               `json:"unmatched,omitempty"`
	GID       string             `json:"gid,omitempty"`
	Candidate string             `json:"mac_candidate,omitempty"`
	Interface *ec2.PeerInterface `json:"peer,omitempty"`
	QPN       *uint32            `json:"local_qpn,omitempty"`
	Synthetic bool               `json:"synthetic,omitempty"`
}

var peerDevice = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

func decodePeer(b []byte, boot time.Time, pid uint32, addresses bool) (peerEvent, error) {
	var e peerEvent
	le := binary.LittleEndian
	if len(b) != 112 || pid == 0 || le.Uint32(b[8:]) != pid {
		return e, errors.New("invalid peer record or target PID")
	}
	e.PID = pid
	e.At = boot.Add(time.Duration(le.Uint64(b)))
	op := le.Uint32(b[12:])
	if op < 1 || op > 4 {
		return e, errors.New("invalid peer operation")
	}
	e.Kind, e.Action = "ah", "create"
	if op > 2 {
		e.Kind = "qp"
	}
	if op%2 == 0 {
		e.Action = "destroy"
	}
	e.ID = le.Uint64(b[16:])
	if e.ID == 0 {
		if e.Action == "create" {
			return e, errors.New("missing resource ID")
		}
		e.Unmatched = true
		return e, nil
	}
	name := b[24:88]
	if n := bytes.IndexByte(name, 0); n > 0 && peerDevice.Match(name[:n]) {
		e.Device = string(name[:n])
	}
	if addresses && le.Uint32(b[108:]) == 1 {
		if e.Kind == "ah" {
			gid := netip.AddrFrom16([16]byte(b[88:104]))
			e.GID = gid.String()
			e.Candidate = ec2.CandidateMAC(gid)
		} else {
			qpn := le.Uint32(b[104:])
			e.QPN = &qpn
		}
	}
	return e, nil
}

func (e peerEvent) write(dst io.Writer, asJSON bool, idx ec2.PeerIndex) error {
	if nic, ok := idx[e.Candidate]; ok && e.Candidate != "" {
		e.Interface = &nic
	}
	if asJSON {
		return json.NewEncoder(dst).Encode(e)
	}
	line := fmt.Sprintf("%s pid=%d %s %s", e.At.Format("15:04:05.000000Z"), e.PID, e.Kind, e.Action)
	if e.Unmatched {
		line += " unmatched=true"
	} else {
		line += fmt.Sprintf(" id=%d", e.ID)
	}
	if e.Device != "" {
		line += " device=" + e.Device
	}
	if e.QPN != nil {
		line += fmt.Sprintf(" local_qpn=%d", *e.QPN)
	}
	if e.GID != "" {
		line += " gid=" + e.GID
	}
	if e.Candidate != "" {
		line += " mac_candidate=" + e.Candidate
	}
	if n := e.Interface; n != nil {
		line += " eni=" + n.ENI + " instance=" + n.Instance
		if n.Card != nil {
			line += fmt.Sprintf(" network_card_index=%d", *n.Card)
		}
	}
	if e.Synthetic {
		line += " synthetic=true"
	}
	_, err := fmt.Fprintln(dst, line)
	return err
}

func demoPeers(show bool, emit func(peerEvent) error) error {
	// Synthetic records go through the same decoder and redaction gate.
	var b [112]byte
	le := binary.LittleEndian
	le.PutUint32(b[8:], 4242)
	copy(b[24:], "rdmap0s0")
	gid := netip.MustParseAddr("fe80::ff:fe00:1").As16()
	copy(b[88:], gid[:])
	le.PutUint32(b[104:], 42)
	le.PutUint32(b[108:], 1)
	for i, op := range []uint32{3, 1, 2, 4} {
		le.PutUint64(b[:], uint64(i+1)*1000000)
		le.PutUint32(b[12:], op)
		id := uint64(1)
		if op <= 2 {
			id = 2
		}
		le.PutUint64(b[16:], id)
		e, err := decodePeer(b[:], time.Unix(0, 0).UTC(), 4242, show)
		if err != nil {
			return err
		}
		e.Synthetic = true
		if err := emit(e); err != nil {
			return err
		}
	}
	return nil
}

// Peers observes EFA address handles and local queue pairs independently.
func Peers(ctx context.Context, args []string, dst, log io.Writer) error {
	f := flag.NewFlagSet("peers", flag.ContinueOnError)
	f.SetOutput(log)
	t := Target{Layer: "peers"}
	t.pidFlags(f)
	t.TaskFlags(f)
	d := f.Duration("duration", 10*time.Second, "observation window, 0 until target exit or interruption")
	demo := f.Bool("demo", false, "show a synthetic AH and QP lifecycle")
	asJSON := f.Bool("json", false, "print JSON Lines")
	show := f.Bool("show-addresses", false, "read and display peer GIDs, candidate MACs and local QP numbers")
	file := f.String("interfaces", "", "private EC2 describe-network-interfaces JSON for --show-addresses")
	f.BoolVar(&t.VerboseVerifier, "vv", false, "include the full verifier log")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	set := map[string]bool{}
	f.Visit(func(v *flag.Flag) { set[v.Name] = true })
	if f.NArg() != 0 || *d < 0 {
		return errors.New("peers expects flags and a nonnegative duration")
	}
	if *demo {
		for name := range set {
			switch name {
			case "demo", "json", "show-addresses", "interfaces":
			default:
				return errors.New("--demo cannot be combined with live options")
			}
		}
	} else {
		if set["wait-timeout"] && !t.Wait || set["expect-pids"] && t.Comm == "" {
			return errors.New("use --wait-timeout with --wait and --expect-pids with --comm")
		}
		if set["pod-uid"] && t.PodUID == "" || set["cgroup"] && t.Cgroup == "" || set["cgroup-prefix"] && t.CgroupPrefix == "" || set["comm"] && t.Comm == "" {
			return errors.New("empty workload selector")
		}
		if err := t.ValidateSelection(); err != nil {
			return err
		}
	}
	var idx ec2.PeerIndex
	if set["interfaces"] {
		if !*show || *file == "" {
			return errors.New("--interfaces requires a local file and --show-addresses")
		}
		in, err := os.Open(*file)
		if err != nil {
			return errors.New("cannot open interface snapshot")
		}
		idx, err = ec2.ReadPeerIndex(in)
		in.Close()
		if err != nil {
			return err
		}
	}
	emit := func(e peerEvent) error { return e.write(dst, *asJSON, idx) }
	if *demo {
		return demoPeers(*show, emit)
	}
	return livePeers(ctx, t, *d, *show, emit, log)
}
