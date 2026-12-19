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
	"slices"
	"strconv"
	"strings"
	"time"
)

const rdmaRoot = "/sys/class/infiniband"

var portMetrics = []string{
	"rdma_write_wrs", "rdma_write_bytes", "rdma_write_wr_err", "rdma_write_recv_bytes",
	"rdma_read_wrs", "rdma_read_bytes", "rdma_read_wr_err", "rdma_read_resp_bytes",
	"send_wrs", "recv_wrs", "send_bytes", "recv_bytes",
	"tx_bytes", "rx_bytes", "tx_pkts", "rx_pkts", "rx_drops",
	"retrans_pkts", "retrans_bytes", "retrans_timeout_events",
	"unresponsive_remote_events", "impaired_remote_conn_events",
}

// Device counters are independent of port traffic. The last two depend on
// kernel verbs support. Only counters present on the host are reported.
var deviceMetrics = []string{
	"submitted_cmds", "completed_cmds", "cmds_err", "no_completion_cmds", "keep_alive_rcvd",
	"alloc_pd_err", "create_qp_err", "create_cq_err", "reg_mr_err", "alloc_ucontext_err",
	"create_ah_err", "mmap_err", "alloc_mr_err", "get_dma_mr_err",
}

func counterNames(scope string) []string {
	if scope == "device" {
		return deviceMetrics
	}
	return portMetrics
}

var devName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

type counterConfig struct {
	devices       []string
	scope         string
	allEFA        bool
	port, samples int
	interval      time.Duration
}

func (c *counterConfig) flags(f *flag.FlagSet) {
	f.Func("device", "RDMA device name, repeat for multiple devices", func(name string) error {
		if !devName.MatchString(name) {
			return errors.New("invalid RDMA device name")
		}
		if slices.Contains(c.devices, name) {
			return errors.New("duplicate RDMA device")
		}
		c.devices = append(c.devices, name)
		return nil
	})
	f.BoolVar(&c.allEFA, "all-efa", false, "sample every device bound to the EFA driver")
	f.StringVar(&c.scope, "scope", "port", "counter scope: port, device or both")
	f.IntVar(&c.port, "port", 1, "port number")
	f.DurationVar(&c.interval, "interval", time.Second, "sampling interval")
	f.IntVar(&c.samples, "samples", 10, "number of deltas after baseline")
}
func snapshot(dir string, names []string) (map[string]uint64, error) {
	s := map[string]uint64{}
	for _, m := range names {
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
		return nil, errors.New("no supported hw_counters found, check the selected scope with doctor")
	}
	return s, nil
}
func delta(prev, now map[string]uint64, names []string) (map[string]uint64, []string) {
	d := map[string]uint64{}
	var reset []string
	for _, m := range names {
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
	At          time.Time         `json:"time"`
	Scope       string            `json:"scope"`
	Device      string            `json:"device"`
	Port        int               `json:"port,omitempty"`
	LifespanMS  *uint64           `json:"lifespan_ms,omitempty"`
	MayBeCached bool              `json:"may_be_cached,omitempty"`
	WindowNS    int64             `json:"window_ns"`
	Delta       map[string]uint64 `json:"delta"`
	Reset       []string          `json:"reset,omitempty"`
	Missing     []string          `json:"missing,omitempty"`
}

// Discovery runs once. Do not mix non-EFA RDMA devices into --all-efa.
func efaDevices(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		driver, err := os.Readlink(filepath.Join(root, entry.Name(), "device", "driver"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if filepath.Base(driver) == "efa" && devName.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	if len(names) == 0 {
		return nil, errors.New("no visible EFA driver links, select a device with --device")
	}
	return names, nil
}

type counterWindow struct {
	device, dir string
	port        int
	at          time.Time
	last        map[string]uint64
}

func (w *counterWindow) sample() (counterRow, error) {
	scope, label := "device", w.device
	if w.port != 0 {
		scope, label = "port", fmt.Sprintf("%s/%d", w.device, w.port)
	}
	names := counterNames(scope)
	current, err := snapshot(w.dir, names)
	if err != nil {
		return counterRow{}, fmt.Errorf("%s %s: %w", scope, label, err)
	}
	now := time.Now()
	row := counterRow{At: now.UTC(), Scope: scope, Device: w.device, Port: w.port}
	if w.last != nil {
		row.WindowNS = now.Sub(w.at).Nanoseconds()
		// The RDMA core may serve a cached sample. Never alter the kernel setting.
		if data, err := os.ReadFile(filepath.Join(w.dir, "lifespan")); err == nil {
			if ms, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32); err == nil {
				row.LifespanMS = &ms
				row.MayBeCached = now.Sub(w.at) < time.Duration(ms)*time.Millisecond
			}
		}
		row.Delta, row.Reset = delta(w.last, current, names)
		for _, m := range names {
			_, had := w.last[m]
			if _, ok := current[m]; had && !ok {
				row.Missing = append(row.Missing, m)
			}
		}
	}
	w.at, w.last = now, current
	return row, nil
}

func (r counterRow) write(o *output) error {
	if o.json {
		return json.NewEncoder(o.dst).Encode(r)
	}
	label := r.Device
	if r.Scope == "port" {
		label += "/" + strconv.Itoa(r.Port)
	}
	line := fmt.Sprintf("%s %s=%s window=%.3fs", r.At.Format("15:04:05.000Z"), r.Scope, label, float64(r.WindowNS)/1e9)
	if r.MayBeCached {
		line += fmt.Sprintf(" may_be_cached=true lifespan_ms=%d", *r.LifespanMS)
	}
	for _, m := range counterNames(r.Scope) {
		if n, ok := r.Delta[m]; ok {
			line += fmt.Sprintf(" %s=+%d", m, n)
		}
	}
	if len(r.Reset) > 0 {
		line += " reset=" + strings.Join(r.Reset, ",")
	}
	if len(r.Missing) > 0 {
		line += " missing=" + strings.Join(r.Missing, ",")
	}
	_, err := fmt.Fprintln(o.dst, line)
	return err
}

func counters(ctx context.Context, c counterConfig, o *output) error {
	return sampleCounters(ctx, rdmaRoot, c, o)
}

func sampleCounters(ctx context.Context, root string, c counterConfig, o *output) error {
	if c.scope != "port" && c.scope != "device" && c.scope != "both" {
		return errors.New("--scope must be port, device or both")
	}
	if c.allEFA == (len(c.devices) > 0) || c.port <= 0 || c.samples <= 0 || c.interval <= 0 {
		return errors.New("select --device or --all-efa and positive port, samples and interval")
	}
	if c.allEFA {
		names, err := efaDevices(root)
		if err != nil {
			return err
		}
		c.devices = names
	}
	var windows []counterWindow
	for _, dev := range c.devices {
		if c.scope != "device" {
			dir := filepath.Join(root, dev, "ports", strconv.Itoa(c.port), "hw_counters")
			windows = append(windows, counterWindow{device: dev, port: c.port, dir: dir})
		}
		if c.scope != "port" {
			dir := filepath.Join(root, dev, "hw_counters")
			windows = append(windows, counterWindow{device: dev, dir: dir})
		}
	}
	for i := range windows {
		if _, err := windows[i].sample(); err != nil {
			return err
		}
	}
	// Wait once per sweep. Read every device before emitting the group so a
	// missing device cannot turn a partial sweep into a successful sample.
	for i := 0; i < c.samples; i++ {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(c.interval):
		}
		rows := make([]counterRow, len(windows))
		for j := range windows {
			row, err := windows[j].sample()
			if err != nil {
				return err
			}
			rows[j] = row
		}
		for _, row := range rows {
			if err := row.write(o); err != nil {
				return err
			}
		}
	}
	return nil
}
