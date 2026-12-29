// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/changhyuni/efadump/internal/trace"
)

func (o *output) timestamp(e trace.Event) string {
	at := e.At.UTC()
	if o.first.IsZero() {
		o.first = at
		o.previous = at
	}
	prev := o.previous
	o.previous = at
	digits, div := 6, 1000
	if o.nano {
		digits, div = 9, 1
	}
	frac := fmt.Sprintf(".%0*d", digits, at.Nanosecond()/div)
	switch o.ts {
	case 1:
		return ""
	case 2:
		return fmt.Sprintf("%d%s", at.Unix(), frac)
	case 3, 5:
		d := at.Sub(prev)
		if o.ts == 5 {
			d = at.Sub(o.first)
		}
		sign := ""
		if d < 0 {
			sign = "-"
			d = -d
		}
		return fmt.Sprintf("%s%02d:%02d:%02d.%0*d", sign, d/time.Hour, d/time.Minute%60, d/time.Second%60, digits, int64(d%time.Second)/int64(div))
	case 4:
		return at.Format("2006-01-02 15:04:05") + frac + "Z"
	default:
		if e.Source == "hook" && !o.nano && at.Nanosecond() == 0 {
			return at.Format("15:04:05Z")
		}
		return at.Format("15:04:05") + frac + "Z"
	}
}

// All dump modes are limited to the same typed metadata as --json.
func (o *output) dumpEvent(e trace.Event, data []byte) error {
	label := "event metadata"
	if o.dumpHeader {
		label = "normalized Upper PDU"
	} else {
		var err error
		data, err = json.Marshal(e)
		if err != nil {
			return err
		}
	}
	var text string
	switch o.dump {
	case "A":
		text = string(data)
	case "X":
		text = strings.TrimSuffix(hex.Dump(data), "\n")
	case "x":
		var b strings.Builder
		for i := 0; i < len(data); i += 16 {
			if i != 0 {
				b.WriteByte('\n')
			}
			fmt.Fprintf(&b, "%08x  % x", i, data[i:min(i+16, len(data))])
		}
		text = b.String()
	}
	_, err := fmt.Fprintf(o.dst, "  [%s]\n%s\n", label, text)
	return err
}
