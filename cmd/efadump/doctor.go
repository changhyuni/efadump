// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"errors"
	"flag"
	"io"

	"github.com/changhyuni/efadump/internal/nccl"
	"github.com/changhyuni/efadump/internal/trace"
)

func doctor(args []string, dst, log io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(log)
	var t trace.Target
	var expect, plugin string
	var asJSON bool
	t.Flags(fs)
	fs.StringVar(&plugin, "nccl-plugin", "", "inspect a trusted NET plugin in the current environment")
	fs.StringVar(&expect, "expect-fabric", "", "require a complete efa or efa-direct reference symbol family")
	fs.BoolVar(&asJSON, "json", false, "print one JSON diagnostic report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if len(t.Additional) > 0 {
		return errors.New("doctor accepts one PID")
	}
	if t.PID < 0 || t.PID > 1<<31-1 {
		return errors.New("invalid PID")
	}
	var checkPlugin, providerFlags bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "nccl-plugin":
			checkPlugin = true
		case "pid", "lib", "symbols", "expect-fabric":
			providerFlags = true
		}
	})
	if checkPlugin {
		if providerFlags || plugin == "" {
			return errors.New("use doctor --nccl-plugin FILE [--json] in the workload environment")
		}
		return nccl.CheckPlugin(plugin, asJSON, dst)
	}
	return trace.Doctor(t, expect, asJSON, dst)
}
