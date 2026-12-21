// SPDX-License-Identifier: BSD-2-Clause
package capture

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/changhyuni/efadump/internal/trace"
)

// Rotating output owns only files created with O_EXCL during this invocation.
// Keep the original descriptors for bounded size rings. Never reopen paths
// with O_TRUNC, even if a user renames a file or substitutes a symlink.
type rotation struct {
	base     string
	size     uint64
	interval time.Duration
	limit    int
	index    int
	written  uint64
	since    time.Time
	current  *os.File
	ring     []*os.File
}

func (r *rotation) name(at time.Time) (string, error) {
	if r.interval == 0 {
		if r.limit > 0 {
			return r.base + fmt.Sprintf("%0*d", len(strconv.Itoa(r.limit-1)), r.index%r.limit), nil
		}
		if r.index == 0 {
			return r.base, nil
		}
		return r.base + strconv.Itoa(r.index), nil
	}
	if !strings.Contains(r.base, "%") {
		return fmt.Sprintf("%s.%04d", r.base, r.index), nil
	}
	var s strings.Builder
	for i := 0; i < len(r.base); i++ {
		if r.base[i] != '%' {
			s.WriteByte(r.base[i])
			continue
		}
		i++
		if i == len(r.base) {
			return "", errors.New("trailing % in -w template")
		}
		switch c := r.base[i]; c {
		case '%':
			s.WriteByte('%')
		case 's':
			s.WriteString(strconv.FormatInt(at.Unix(), 10))
		default:
			layout := map[byte]string{'Y': "2006", 'm': "01", 'd': "02", 'H': "15", 'M': "04", 'S': "05"}[c]
			if layout == "" {
				return "", fmt.Errorf("unsupported time format %%%c", c)
			}
			s.WriteString(at.UTC().Format(layout))
		}
	}
	return s.String(), nil
}

func (r *rotation) next(at time.Time) error {
	if r.current != nil {
		if r.size == 0 || r.limit == 0 {
			err := r.current.Close()
			r.current = nil
			if err != nil {
				return err
			}
		}
		r.index++
	}
	if r.interval > 0 && r.limit > 0 && r.index >= r.limit {
		return errLimit
	}
	name, err := r.name(at)
	if err != nil {
		return err
	}
	if r.size > 0 && r.limit > 0 && r.index >= r.limit {
		f := r.ring[r.index%r.limit]
		info, e := os.Lstat(name)
		if e != nil {
			return e
		}
		held, e := f.Stat()
		if e != nil {
			return e
		}
		if !os.SameFile(info, held) {
			return errors.New("rotation path was replaced")
		}
		if err = f.Truncate(0); err != nil {
			return err
		}
		if _, err = f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		r.current = f
	} else {
		f, e := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		r.current = f
		if r.size > 0 && r.limit > 0 {
			r.ring = append(r.ring, f)
		}
	}
	r.written = 0
	r.since = at
	return (captureWriter{r}).header()
}

func (r *rotation) Write(b []byte) (int, error) {
	n, err := r.current.Write(b)
	r.written += uint64(n)
	return n, err
}

func (r *rotation) event(e trace.Event) error {
	// Never split a record. A single event may exceed a small -C threshold.
	var record bytes.Buffer
	if err := (captureWriter{&record}).event(e); err != nil {
		return err
	}
	if r.current == nil || (r.size > 0 && r.written+uint64(record.Len()) > r.size) || (r.interval > 0 && e.At.Sub(r.since) >= r.interval) {
		if err := r.next(e.At); err != nil {
			return err
		}
	}
	_, err := record.WriteTo(r)
	return err
}

func (r *rotation) close() error {
	if len(r.ring) > 0 {
		var errs []error
		for _, f := range r.ring {
			if err := f.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	if r.current != nil {
		return r.current.Close()
	}
	return nil
}
