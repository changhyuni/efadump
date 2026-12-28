// SPDX-License-Identifier: BSD-2-Clause
package host

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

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

// Use measured port totals directly. Operation counters can overlap those
// totals. Keep the hardware names and units in JSON, including for drops.
var directionColumns = []struct{ name, label string }{
	{"tx_bytes", "tx"}, {"rx_bytes", "rx"},
	{"send_bytes", "send"}, {"recv_bytes", "recv"},
	{"rdma_write_bytes", "write"}, {"rdma_write_recv_bytes", "write_rx"},
	{"rdma_read_resp_bytes", "read_resp_tx"}, {"rdma_read_bytes", "read_rx"},
	{"rx_drops", "rx_drops"},
}

type counterConfig struct {
	directions bool
	counterView
	devices       []string
	scope         string
	allEFA        bool
	port, samples int
	interval      time.Duration
}

func (c *counterConfig) flags(f *flag.FlagSet) {
	f.BoolVar(&c.directions, "directions", false, "show port TX/RX, send, receive, RDMA bytes and RX drops")
	f.BoolVar(&c.sum, "sum", false, "print one complete total per scope and sweep")
	f.BoolVar(&c.nonzero, "nonzero", false, "omit zero deltas")
	f.BoolVar(&c.rate, "gb-per-sec", false, "show decimal GB/s for byte counters")
	f.Func("fields", "comma-separated counter names", c.selectFields)
	f.Func("device", "EFA device name, repeat for multiple devices", func(name string) error {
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
		return nil, errors.New("no supported hw_counters found, check the selected scope with efadump devices")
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
	directions  bool
	At          time.Time          `json:"time"`
	Scope       string             `json:"scope"`
	Device      string             `json:"device"`
	Port        int                `json:"port,omitempty"`
	LifespanMS  *uint64            `json:"lifespan_ms,omitempty"`
	MayBeCached bool               `json:"may_be_cached,omitempty"`
	WindowNS    int64              `json:"window_ns,omitempty"`
	MinWindow   int64              `json:"min_window_ns,omitempty"`
	MaxWindow   int64              `json:"max_window_ns,omitempty"`
	Devices     int                `json:"devices,omitempty"`
	GBPerSec    map[string]float64 `json:"gb_per_sec,omitempty"`
	Delta       map[string]uint64  `json:"delta"`
	Reset       []string           `json:"reset,omitempty"`
	Missing     []string           `json:"missing,omitempty"`
}

type counterWindow struct {
	device, dir string
	names       []string
	port        int
	at          time.Time
	last        map[string]uint64
}

func (w *counterWindow) sample() (counterRow, error) {
	scope, label := "device", w.device
	if w.port != 0 {
		scope, label = "port", fmt.Sprintf("%s/%d", w.device, w.port)
	}
	names := w.names
	if len(names) == 0 {
		names = counterNames(scope)
	}
	current, err := snapshot(w.dir, names)
	if err != nil {
		return counterRow{}, fmt.Errorf("%s %s: %w. %s", scope, label, err, counterHint())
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

func (r counterRow) write(dst io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(dst).Encode(r)
	}
	label := r.Device
	if r.Scope == "port" {
		label += "/" + strconv.Itoa(r.Port)
	}
	line := fmt.Sprintf("%s %s=%s window=%.3fs", r.At.Format("15:04:05.000Z"), r.Scope, label, float64(r.WindowNS)/1e9)
	if r.Devices > 0 {
		line = fmt.Sprintf("%s %s=%s devices=%d window=%.3f..%.3fs", r.At.Format("15:04:05.000Z"), r.Scope, label, r.Devices, float64(r.MinWindow)/1e9, float64(r.MaxWindow)/1e9)
	}
	if r.MayBeCached && r.LifespanMS == nil {
		line += " may_be_cached=true"
	}
	if r.MayBeCached && r.LifespanMS != nil {
		line += fmt.Sprintf(" may_be_cached=true lifespan_ms=%d", *r.LifespanMS)
	}
	field := func(m, label string) {
		if v, ok := r.GBPerSec[m]; ok {
			line += fmt.Sprintf(" %s=%.3fGB/s", label, v)
		} else if n, ok := r.Delta[m]; ok {
			line += fmt.Sprintf(" %s=+%d", label, n)
		}
	}
	if r.directions {
		for _, col := range directionColumns {
			field(col.name, col.label)
		}
	} else {
		for _, m := range counterNames(r.Scope) {
			field(m, m)
		}
	}
	if len(r.Reset) > 0 {
		line += " reset=" + strings.Join(r.Reset, ",")
	}
	if len(r.Missing) > 0 {
		line += " missing=" + strings.Join(r.Missing, ",")
	}
	_, err := fmt.Fprintln(dst, line)
	return err
}

// Counters samples the requested EFA device and port counters.
func Counters(ctx context.Context, args []string, dst, log io.Writer) error {
	fs := flag.NewFlagSet("counters", flag.ContinueOnError)
	fs.SetOutput(log)
	var cfg counterConfig
	cfg.flags(fs)
	asJSON := fs.Bool("json", false, "print JSON Lines")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if cfg.scope == "device" {
		var portSet bool
		fs.Visit(func(f *flag.Flag) { portSet = portSet || f.Name == "port" })
		if portSet {
			return errors.New("--port requires --scope port or both")
		}
	}
	return sampleCounters(ctx, RDMARoot, cfg, dst, *asJSON)
}

// Validate the entire selection before each sweep, including the baseline.
// A device name may have been reassigned since discovery.
func checkEFASelection(root string, names []string) error {
	for _, name := range names {
		ok, err := efaBound(root, name)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s: cannot verify EFA driver binding. %s", name, counterHint())
		}
	}
	return nil
}

func sampleCounters(ctx context.Context, root string, c counterConfig, dst io.Writer, asJSON bool) error {
	if c.scope != "port" && c.scope != "device" && c.scope != "both" {
		return errors.New("--scope must be port, device or both")
	}
	if c.allEFA == (len(c.devices) > 0) || c.port <= 0 || c.samples <= 0 || c.interval <= 0 {
		return errors.New("select --device or --all-efa and positive port, samples and interval")
	}
	if c.directions {
		if c.scope != "port" || len(c.fields) != 0 {
			return errors.New("--directions requires port scope and cannot be combined with --fields")
		}
		for _, col := range directionColumns {
			c.fields = append(c.fields, col.name)
		}
	}
	if err := c.validate(c.scope); err != nil {
		return err
	}
	if c.allEFA {
		names, err := efaDevices(root)
		if err != nil {
			return err
		}
		c.devices = names
	}
	if err := checkEFASelection(root, c.devices); err != nil {
		return err
	}
	var windows []counterWindow
	for _, dev := range c.devices {
		if names := c.selected("port"); c.scope != "device" && len(names) > 0 {
			dir := filepath.Join(root, dev, "ports", strconv.Itoa(c.port), "hw_counters")
			windows = append(windows, counterWindow{device: dev, names: names, port: c.port, dir: dir})
		}
		if names := c.selected("device"); c.scope != "port" && len(names) > 0 {
			dir := filepath.Join(root, dev, "hw_counters")
			windows = append(windows, counterWindow{device: dev, names: names, dir: dir})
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
		if err := checkEFASelection(root, c.devices); err != nil {
			return err
		}
		rows := make([]counterRow, len(windows))
		for j := range windows {
			row, err := windows[j].sample()
			if err != nil {
				return err
			}
			rows[j] = row
		}
		rows, err := c.present(rows)
		if err != nil {
			return err
		}
		for _, row := range rows {
			row.directions = c.directions
			if err := row.write(dst, asJSON); err != nil {
				return err
			}
		}
	}
	return nil
}
