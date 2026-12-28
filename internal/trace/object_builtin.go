// SPDX-License-Identifier: BSD-2-Clause
//go:build linux && amd64 && !efadump_local

package trace

import _ "embed"

//go:embed trace_bpfel.o
var object []byte

//go:embed peers_bpfel.o
var peerObject []byte
