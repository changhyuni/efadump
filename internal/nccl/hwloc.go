// SPDX-License-Identifier: BSD-2-Clause
package nccl

import (
	"debug/elf"
	"errors"
)

// Inspect the specified artifact, never dlopen it or infer process bindings.
type hwlocExports struct {
	Init bool `json:"hwloc_topology_init"`
	Load bool `json:"hwloc_topology_load"`
}

func inspectHWLoc(path string) (*hwlocExports, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, errors.New("cannot open framework ELF, supply a trusted shared library")
	}
	defer f.Close()
	syms, err := f.DynamicSymbols()
	if err != nil || f.Type != elf.ET_DYN {
		return nil, errors.New("expected a framework shared object with dynamic symbols")
	}
	var exports hwlocExports
	for _, sym := range syms {
		bind, visibility := elf.ST_BIND(sym.Info), elf.ST_VISIBILITY(sym.Other)
		if sym.Section == elf.SHN_UNDEF || (bind != elf.STB_GLOBAL && bind != elf.STB_WEAK) ||
			(visibility != elf.STV_DEFAULT && visibility != elf.STV_PROTECTED) ||
			(elf.ST_TYPE(sym.Info) != elf.STT_FUNC && elf.ST_TYPE(sym.Info) != elf.STT_GNU_IFUNC) {
			continue
		}
		switch sym.Name {
		case "hwloc_topology_init":
			exports.Init = true
		case "hwloc_topology_load":
			exports.Load = true
		}
	}
	return &exports, nil
}
