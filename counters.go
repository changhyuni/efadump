package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var metrics = []string{"rdma_write_wrs", "rdma_write_bytes", "rdma_write_wr_err", "rdma_write_recv_bytes", "rdma_read_wrs", "rdma_read_bytes", "rdma_read_wr_err", "send_wrs", "recv_wrs", "tx_bytes", "rx_bytes", "rx_drops", "retrans_pkts", "retrans_bytes", "retrans_timeout_events", "unresponsive_remote_events", "impaired_remote_conn_events"}
var devName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

type counterConfig struct {
	device        string
	port, samples int
	interval      time.Duration
}

func (c *counterConfig) flags(f *flag.FlagSet) {
	f.StringVar(&c.device, "device", "", "RDMA device name from /sys/class/infiniband")
	f.IntVar(&c.port, "port", 1, "port number")
	f.DurationVar(&c.interval, "interval", time.Second, "sampling interval")
	f.IntVar(&c.samples, "samples", 10, "number of deltas after baseline")
}
func snapshot(dir string) (map[string]uint64, error) {
	s := map[string]uint64{}
	for _, m := range metrics {
		v, err := os.ReadFile(filepath.Join(dir, m))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		n, err := strconv.ParseUint(strings.TrimSpace(string(v)), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid counter %s", m)
		}
		s[m] = n
	}
	if len(s) == 0 {
		return nil, errors.New("no supported hw_counters found, use doctor to check device and port")
	}
	return s, nil
}
func delta(prev, now map[string]uint64) (map[string]uint64, []string) {
	d := map[string]uint64{}
	var reset []string
	for _, m := range metrics {
		n, ok := now[m]
		p, had := prev[m]
		if !ok || !had {
			continue
		}
		if n < p {
			reset = append(reset, m)
			continue
		}
		d[m] = n - p
	}
	return d, reset
}

type counterRow struct {
	At       time.Time         `json:"time"`
	Scope    string            `json:"scope"`
	Device   string            `json:"device"`
	Port     int               `json:"port"`
	WindowNS int64             `json:"window_ns"`
	Delta    map[string]uint64 `json:"delta"`
	Reset    []string          `json:"reset,omitempty"`
}

func counters(ctx context.Context, c counterConfig, o *output) error {
	if !devName.MatchString(c.device) || c.port <= 0 || c.samples <= 0 || c.interval <= 0 {
		return errors.New("supply a valid --device and positive port, samples and interval")
	}
	dir := filepath.Join("/sys/class/infiniband", c.device, "ports", strconv.Itoa(c.port), "hw_counters")
	prev, err := snapshot(dir)
	if err != nil {
		return err
	}
	last := time.Now()
	for i := 0; i < c.samples; i++ {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(c.interval):
		}
		current, err := snapshot(dir)
		if err != nil {
			return err
		}
		now := time.Now()
		d, resets := delta(prev, current)
		r := counterRow{now.UTC(), "port", c.device, c.port, now.Sub(last).Nanoseconds(), d, resets}
		if o.json {
			if err = json.NewEncoder(o.dst).Encode(r); err != nil {
				return err
			}
		} else {
			line := fmt.Sprintf("%s port=%s/%d window=%.3fs", r.At.Format("15:04:05.000Z"), c.device, c.port, now.Sub(last).Seconds())
			for _, m := range metrics {
				if n, ok := d[m]; ok {
					line += fmt.Sprintf(" %s=+%d", m, n)
				}
			}
			if len(resets) > 0 {
				line += " reset=" + strings.Join(resets, ",")
			}
			if _, err = fmt.Fprintln(o.dst, line); err != nil {
				return err
			}
		}
		prev, last = current, now
	}
	return nil
}
