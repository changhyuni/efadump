// SPDX-License-Identifier: BSD-2-Clause
// Package kubernetes embeds the same read-only collector used by the lab.
package kubernetes

import _ "embed"

//go:embed placement.py
var PlacementScript string
