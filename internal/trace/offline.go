// SPDX-License-Identifier: BSD-2-Clause
//go:build !linux || !amd64

package trace

import (
	"context"
	"debug/elf"
	"errors"
	"io"
	"time"
)

var errLive = errors.New("live EFA tracing requires Linux x86-64, use -r or explain for offline analysis")

func Live(context.Context, Target, time.Duration, func(Event) error, io.Writer) error { return errLive }
func checkPID(int) error                                                              { return errLive }
func mappedLibrary(int, string) (providerImage, error)                                { return providerImage{}, errLive }
func targetDebugFile(string, string) (*elf.File, error)                               { return nil, errLive }

func livePeers(context.Context, Target, time.Duration, bool, func(peerEvent) error, io.Writer) error {
	return errLive
}
