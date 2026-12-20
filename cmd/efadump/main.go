// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// Release a blocked stdin reader on a pipe as well as detaching live probes.
	go func() { <-ctx.Done(); _ = os.Stdin.Close() }()
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	interrupted := ctx.Err() != nil
	stop()
	if err != nil {
		if interrupted && (errors.Is(err, os.ErrClosed) || errors.Is(err, context.Canceled)) {
			return
		}
		fmt.Fprintln(os.Stderr, "efadump:", err)
		os.Exit(1)
	}
}
