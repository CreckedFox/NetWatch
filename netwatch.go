// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

type probe struct {
	OK, NA            bool
	Avg, Jitter, Loss float64
	Method            string `json:"method,omitempty"`
	Reason            string `json:"reason,omitempty"`
}

type device struct {
	IP, MAC, Hostname, Vendor string
	FirstSeen                 time.Time `json:"first_seen"`
	LastSeen                  time.Time `json:"last_seen"`
	Online                    bool
}

type event struct {
	Time       time.Time
	Kind, Text string
}

type live struct {
	Updated             time.Time
	Probed, Have6       bool
	Iface, Gateway, VPN string
	IPv6Gateway         string `json:"ipv6_gateway,omitempty"`
	IPv6Interface       string `json:"ipv6_interface,omitempty"`
	DaemonVersion       string `json:"daemon_version,omitempty"`
	GeoEnabled          bool   `json:"geo_enabled,omitempty"`
	GeoChecked          bool   `json:"geo_checked,omitempty"`
	Public4, Public6    publicIP
	ARP                 bool
	LocalIP             string `json:"local_ip"`
	GW, V4, V6          probe
	RX, TX              uint64
	TrafficInterval     string           `json:"traffic_interval,omitempty"`
	TrafficSamples      [][2]uint64      `json:"traffic_samples,omitempty"`
	LinkDown            bool             `json:"link_down,omitempty"`
	FlowCapture         bool             `json:"flow_capture,omitempty"`
	VPNInterfaces       []string         `json:"vpn_interfaces,omitempty"`
	VPNPeers            []netip.AddrPort `json:"vpn_peers,omitempty"`
	IPv4Path, IPv6Path  string
	Links               []lanLink     `json:"links,omitempty"`
	Neighbors           []lanNeighbor `json:"neighbors,omitempty"`
	IdleInterval        time.Duration `json:"idle_interval,omitempty"`
	Devices             []device
	Events              []event
}

type sample struct {
	T            int64
	A, AL, B, BL float64
	Outage       outageKind `json:"outage,omitempty"`
}

type outageKind string

const (
	internetDown outageKind = "internet-down"
	linkDown     outageKind = "link-down"
)

type options struct {
	state, historyPath    string
	demo, notify          bool
	panelFormat           string
	latency, loss, jitter float64
}

type app struct {
	options
	now             time.Time
	live            live
	stateNotice     string
	history         []sample
	historyInfo     os.FileInfo
	historyNote     string
	tab, period     int
	selection       int
	eventOffset     int
	networkSection  int
	rates           [][2]uint64
	counter         [4][2]string
	deviceMAC       string
	aliases         map[string]string
	aliasPath       string
	edit            bool
	draft           []rune
	notice          string
	lastAlert       time.Time
	links           []click
	prefs           preferences
	settingsPath    string
	overlay         string
	overlayScroll   int
	flows           []flow
	flowInfo        string
	flowSelection   int
	flowDetail      *flow
	flowSide        bool
	lanScroll       int
	resolve         chan endpointInfo
	endpointDetails map[netip.Addr]endpointInfo
	resolving       bool
}

type click struct {
	y, start, end int
	key           string
}

var pages = []string{"Overview", "Devices", "Traffic", "History", "Network", "Events", "Flows", "LAN"}
var periods = []time.Duration{30 * time.Minute, time.Hour, 3 * time.Hour, 24 * time.Hour}
var periodNames = []string{"30m", "1h", "3h", "24h"}

const (
	statePath   = "/run/netwatch/state.json"
	historyPath = "/var/lib/netwatch/history.log"
	version     = "1.1.0"
)

func main() {
	if err := dispatch(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func dispatch(args []string) error {
	if len(args) > 0 && args[0] == "daemon" {
		return daemonCommand(args[1:])
	}
	check := len(args) > 0 && args[0] == "check"
	if check {
		args = args[1:]
	}
	var opt options
	flags := flag.NewFlagSet("netwatch", flag.ContinueOnError)
	flags.StringVar(&opt.state, "state", statePath, "Daemon state file")
	flags.StringVar(&opt.historyPath, "history", historyPath, "Daemon history file")
	flags.BoolVar(&opt.demo, "demo", false, "Show labeled sample data")
	flags.BoolVar(&opt.notify, "notify", false, "Show desktop alerts via notify-send")
	flags.Float64Var(&opt.latency, "warn-latency", 80, "Latency warning threshold in ms")
	flags.Float64Var(&opt.loss, "warn-loss", 2, "Packet loss warning threshold in percent")
	flags.Float64Var(&opt.jitter, "warn-jitter", 25, "Jitter warning threshold in ms")
	panel := flags.Bool("panel", false, "Stream one status line per second")
	flags.StringVar(&opt.panelFormat, "format", "ansi", "Panel format: ansi, plain, waybar, polybar")
	showVersion := flags.Bool("version", false, "Print version")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: netwatch [options] | netwatch daemon [options] | netwatch check [options]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unknown argument %q", flags.Arg(0))
	}
	if *showVersion {
		fmt.Println("netwatch " + version)
		return nil
	}
	if check {
		return checkDaemon(opt)
	}
	if *panel {
		return runPanel(opt)
	}
	return run(opt)
}

func readState(path string) (live, error) {
	var state live
	file, err := os.Open(path)
	if err != nil {
		return state, err
	}
	defer file.Close()
	err = json.NewDecoder(io.LimitReader(file, 8<<20)).Decode(&state)
	return state, err
}

func readHistory(path string, cutoff int64) ([]sample, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var history []sample
	scanner := bufio.NewScanner(io.LimitReader(file, 16<<20))
	for scanner.Scan() {
		var point sample
		if json.Unmarshal(scanner.Bytes(), &point) == nil && point.T >= cutoff {
			history = append(history, point)
		}
	}
	sort.SliceStable(history, func(i, j int) bool { return history[i].T < history[j].T })
	return history, scanner.Err()
}

func (a *app) refresh() {
	a.now = time.Now()
	if a.demo {
		a.live.Updated = a.now
		return
	}
	a.loadLive()
	a.refreshFlows()
	sort.SliceStable(a.live.Events, func(i, j int) bool { return a.live.Events[i].Time.After(a.live.Events[j].Time) })
	a.refreshHistory()
	a.refreshTraffic()
	a.notifyEvents()
	if a.prefs.Interval > 0 {
		requestInterval(a.state, a.prefs.Interval)
	} else {
		heartbeat(a.state)
	}
}

func (a *app) loadLive() {
	state, err := readState(a.state)
	a.live = state
	switch {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		a.live = live{}
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		a.stateNotice = "Daemon state: " + err.Error() + " · " + a.state
	case errors.Is(err, os.ErrNotExist):
		a.stateNotice = "Daemon state file missing · " + a.state
	case a.live.Updated.IsZero():
		a.stateNotice = "Daemon stopped or has not published state"
	case a.now.Sub(a.live.Updated) > 15*time.Second:
		a.stateNotice = "Daemon state is stale · " + age(a.now, a.live.Updated) + " old"
	default:
		a.stateNotice = ""
	}
}

func (a *app) refreshHistory() {
	info, err := os.Stat(a.historyPath)
	if err != nil {
		a.historyInfo = nil
		a.history = nil
		a.historyNote = "History unavailable · " + a.historyPath
		return
	}
	if a.historyInfo != nil && os.SameFile(info, a.historyInfo) &&
		info.Size() == a.historyInfo.Size() && info.ModTime() == a.historyInfo.ModTime() {
		return
	}
	history, err := readHistory(a.historyPath, a.now.Add(-25*time.Hour).Unix())
	if err != nil {
		a.historyNote = "Unable to read history · " + a.historyPath
		return
	}
	a.history, a.historyInfo, a.historyNote = history, info, ""
}

func (a *app) refreshTraffic() {
	if a.stateNotice != "" {
		a.rates = nil
		a.counter = [4][2]string{}
		return
	}
	if a.live.TrafficInterval != "" {
		a.rates = a.live.TrafficSamples
	} else {
		a.rates = append(a.rates, [2]uint64{a.live.RX, a.live.TX})
		if len(a.rates) > trafficSamples {
			a.rates = a.rates[1:]
		}
	}
	a.updateCounters()
}

func (a *app) updateCounters() {
	iface := a.live.Iface
	if a.stateNotice != "" || a.tab != 2 || iface == "" || iface == "." || iface == ".." || strings.Contains(iface, "/") {
		return
	}
	for i, field := range []string{"bytes", "packets", "errors", "dropped"} {
		for j, direction := range []string{"rx", "tx"} {
			raw, _ := os.ReadFile(filepath.Join("/sys/class/net", iface, "statistics", direction+"_"+field))
			a.counter[i][j] = strings.TrimSpace(string(raw))
		}
	}
}

const (
	ink    = "#d4d4d4"
	subtle = "#bbbbbb"
	muted  = "#a6a6a6"
	accent = "#9cdcfe"
	violet = "#c586c0"
	green  = "#b5cea8"
	yellow = "#d7ba7d"
	red    = "#ea6962"
	grid   = "#444444"
	back   = "#000000"
	top    = "#000000"
	active = "#292929"
)

type cell struct {
	text, fg, bg string
	bold         bool
}

type line []cell

func txt(s string) cell         { return cell{text: s, fg: ink} }
func tint(s, color string) cell { return cell{text: s, fg: color} }
func bold(s, color string) cell { return cell{text: s, fg: color, bold: true} }

func clean(r rune) rune {
	if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
		return '�'
	}
	return r
}

func runeWidth(r rune) int {
	switch {
	case unicode.Is(unicode.Mn, r), unicode.Is(unicode.Me, r):
		return 0
	case r >= 0x1100 && (r <= 0x115f || r == 0x2329 || r == 0x232a ||
		r >= 0x2e80 && r <= 0xa4cf || r >= 0xac00 && r <= 0xd7a3 ||
		r >= 0xf900 && r <= 0xfaff || r >= 0xfe10 && r <= 0xfe6f ||
		r >= 0xff00 && r <= 0xff60 || r >= 0xffe0 && r <= 0xffe6 ||
		r >= 0x1f300 && r <= 0x1faff || r >= 0x20000):
		return 2
	default:
		return 1
	}
}

func cut(s string, maxWidth int) (string, int) {
	var out strings.Builder
	width := 0
	for _, r := range s {
		r = clean(r)
		size := runeWidth(r)
		if width+size > maxWidth {
			break
		}
		if width > 0 || size > 0 {
			out.WriteRune(r)
			width += size
		}
	}
	return out.String(), width
}

func fit(s string, width int) string {
	s, n := cut(s, width)
	return s + strings.Repeat(" ", max(0, width-n))
}

func style(out *strings.Builder, value string, base int) {
	color, _ := strconv.ParseUint(strings.TrimPrefix(value, "#"), 16, 24)
	fmt.Fprintf(out, "\x1b[%d;2;%d;%d;%dm", base, color>>16, color>>8&255, color&255)
}

func printLine(out *strings.Builder, row line, width int) {
	bg := back
	if len(row) > 0 && row[0].bg != "" {
		bg = row[0].bg
	}
	for _, chunk := range row {
		value, n := cut(chunk.text, width)
		if value == "" {
			continue
		}
		out.WriteString("\x1b[0m")
		style(out, bg, 48)
		if chunk.bg != "" && chunk.bg != bg {
			style(out, chunk.bg, 48)
		}
		style(out, chunk.fg, 38)
		if chunk.bold {
			out.WriteString("\x1b[1m")
		}
		out.WriteString(value)
		width -= n
	}
	style(out, bg, 48)
	if width > 0 {
		out.WriteString(strings.Repeat(" ", width))
	}
	out.WriteString("\x1b[0m")
}

func heading(s string) line { return line{bold("  "+s, accent)} }
func notes(s string) line   { return line{tint("  "+s, subtle)} }

func (a *app) level(p probe) (string, string) {
	switch {
	case a.stateNotice != "", !a.live.Probed:
		return "WAIT", subtle
	case p.NA:
		return "N/A", subtle
	case !p.OK || p.Loss >= 100:
		return "DOWN", red
	case p.Avg > a.latency || p.Loss > a.loss || p.Jitter > a.jitter:
		return "DEGRADED", yellow
	default:
		return "ONLINE", green
	}
}

func (a *app) v6() probe {
	p := a.live.V6
	if !a.live.Have6 {
		p.NA = true
		if p.Reason == "" {
			p.Reason = "No IPv6 route to probe targets"
		}
	}
	return p
}

func (a *app) health() (string, string) {
	gw, _ := a.level(a.live.GW)
	v4, _ := a.level(a.live.V4)
	v6, _ := a.level(a.v6())
	switch {
	case v4 == "WAIT":
		return "WAITING", subtle
	case a.live.LinkDown:
		return "OFFLINE", red
	case v4 == "DOWN" && (v6 == "DOWN" || v6 == "N/A") || v4 == "N/A" && v6 == "DOWN":
		return "OFFLINE", red
	case v4 == "N/A" && v6 == "N/A":
		return "UNAVAILABLE", yellow
	case gw == "DOWN" || gw == "DEGRADED" || v4 == "DOWN" || v4 == "DEGRADED" || v6 == "DOWN" || v6 == "DEGRADED":
		return "DEGRADED", yellow
	default:
		return "ONLINE", green
	}
}

func (a *app) connection() []line {
	rows := []line{heading("Connection"), notes(fmt.Sprintf("  %-10s %-10s %8s %8s %8s", "PATH", "STATUS", "RTT", "LOSS", "JITTER"))}
	for i, p := range []probe{a.live.GW, a.live.V4, a.v6()} {
		name, color := a.level(p)
		detail := p.Method
		data := ""
		switch name {
		case "ONLINE", "DEGRADED":
			data = fmt.Sprintf("%8s %8s %8s", milliseconds(p.Avg), fmt.Sprintf("%.1f%%", p.Loss), milliseconds(p.Jitter))
		case "DOWN":
			data = fmt.Sprintf("%8s %8s %8s", "no RTT", fmt.Sprintf("%.1f%%", p.Loss), "—")
			detail = probeDetail(p, "No reply")
		case "WAIT":
			data, detail = "Waiting for measurements", ""
		case "N/A":
			data, detail = probeDetail(p, "Unavailable"), ""
		}
		rows = append(rows, line{txt("    " + fit([]string{"Gateway", "IPv4", "IPv6"}[i], 11)),
			bold(fit(name, 11), color), txt(data), tint("  "+detail, muted)})
	}
	return rows
}

func probeDetail(p probe, fallback string) string {
	switch {
	case p.Reason == "":
		return fallback
	case p.Method == "":
		return p.Reason
	default:
		return p.Method + " · " + p.Reason
	}
}

func milliseconds(value float64) string {
	if value > 0 && value < 10 {
		return fmt.Sprintf("%.1f ms", value)
	}
	return fmt.Sprintf("%.0f ms", value)
}

func rate(value uint64) string {
	n := float64(value)
	for _, unit := range []string{"B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"} {
		if n < 1024 || unit == "TiB/s" {
			if unit == "B/s" {
				return fmt.Sprintf("%d %s", value, unit)
			}
			return fmt.Sprintf("%.1f %s", n, unit)
		}
		n /= 1024
	}
	return "—"
}

func age(now, then time.Time) string {
	if then.IsZero() {
		return "—"
	}
	elapsed := max(0, now.Sub(then))
	if elapsed < time.Minute {
		return fmt.Sprintf("%ds", elapsed/time.Second)
	}
	if elapsed < time.Hour {
		return fmt.Sprintf("%dm", elapsed/time.Minute)
	}
	if elapsed < 24*time.Hour {
		return fmt.Sprintf("%dh", elapsed/time.Hour)
	}
	return fmt.Sprintf("%dd", elapsed/(24*time.Hour))
}

func present(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func (a *app) speed(index int) string {
	if a.stateNotice != "" {
		return "—"
	}
	return rate([2]uint64{a.live.RX, a.live.TX}[index])
}

func (a *app) overview(width, height int) []line {
	var rows []line
	add := func(title string, body []line) {
		if len(rows)+len(body)+2 <= height {
			rows = append(rows, frame(width, title, body)...)
		}
	}
	if !a.prefs.Hidden["status"] && height >= 4 {
		rows = append(rows, a.statusWidget(width)...)
	}
	if !a.prefs.Hidden["connection"] {
		connection := a.connection()
		lines := append([]line(nil), connection[1:3]...)
		if !a.prefs.Hidden["ipv4"] {
			lines = append(lines, connection[3])
		}
		if !a.prefs.Hidden["ipv6"] {
			lines = append(lines, connection[4])
		}
		add("Connection", lines)
	}
	if !a.prefs.Hidden["traffic"] {
		online := 0
		for _, d := range a.live.Devices {
			if d.Online {
				online++
			}
		}
		stats := line{tint("    ↓  ", accent), txt(a.speed(0)), tint("     ↑  ", violet), txt(a.speed(1)),
			tint(fmt.Sprintf("       %d / %d devices online", online, len(a.live.Devices)), subtle)}
		add("Traffic & LAN", []line{stats})
	}
	budget := height - len(rows)
	v4, v6 := !a.prefs.Hidden["ipv4"], !a.prefs.Hidden["ipv6"]
	if budget >= 5 && (v4 || v6) {
		if v4 && v6 {
			rows = append(rows, a.historyPlots(width, min(22, budget-1))...)
		} else {
			family := 0
			if v6 {
				family = 1
			}
			start, end := a.now.Add(-periods[a.period]).Unix(), a.now.Unix()
			columns := a.buckets(start, end, (width-11)*2)[family]
			_, _, peak := bucketStats(columns)
			rows = append(rows, a.latencyFrame(family, width, min(16, budget-1), latencyScale(peak), start, end, columns)...)
		}
		rows = append(rows, outageLegend())
	}
	if !a.prefs.Hidden["events"] && len(a.live.Events) > 0 {
		add("Latest event", []line{eventLine(a.live.Events[0])})
	}
	if len(rows) == 0 {
		add("Dashboard", []line{notes("Press w to choose visible widgets")})
	}
	return rows
}

type bucket struct {
	sum, loss    float64
	count, valid int
	outage       outageKind
	unavailable  bool
}

func (a *app) buckets(start, end int64, width int) [2][]bucket {
	result := [2][]bucket{make([]bucket, width), make([]bucket, width)}
	for _, point := range a.history {
		if point.T < start || point.T > end {
			continue
		}
		x := min(width-1, int((point.T-start)*int64(width)/(end-start)))
		for family, ms := range []float64{point.A, point.B} {
			loss := [2]float64{point.AL, point.BL}[family]
			b := &result[family][x]
			b.outage = lastOutage(b.outage, point.Outage)
			if loss < 0 {
				b.unavailable = true
				continue
			}
			b.count++
			b.loss += loss
			if loss < 100 && ms >= 0 {
				b.valid++
				b.sum += ms
			}
		}
	}
	return result
}

func lastOutage(prior, next outageKind) outageKind {
	if prior == linkDown || next == "" {
		return prior
	}
	return next
}

func bucketStats(columns []bucket) (int, float64, float64) {
	var count int
	var loss, peak float64
	for _, col := range columns {
		count += col.count
		loss += col.loss
		if col.valid > 0 {
			peak = max(peak, col.sum/float64(col.valid))
		}
	}
	if count > 0 {
		loss /= float64(count)
	}
	return count, loss, peak
}

func latencyScale(peak float64) float64 {
	peak = max(peak, 20)
	magnitude := math.Pow10(int(math.Floor(math.Log10(peak))))
	for _, step := range []float64{1, 2, 4, 6, 8, 10} {
		if peak <= step*magnitude {
			return step * magnitude
		}
	}
	return peak
}

type plotCell struct {
	dots rune
	down bool
}

type plotSample struct {
	x, y int
	down bool
}

func plotPoint(cells [][]plotCell, x, y int, down bool) {
	dots := [2][4]rune{{1, 2, 4, 64}, {8, 16, 32, 128}}
	cell := &cells[y/4][x/2]
	cell.dots |= dots[x%2][y%4]
	cell.down = cell.down || down
}

func plotLine(cells [][]plotCell, x0, y0, x1, y1 int, down bool) {
	steps := max(x1-x0, int(math.Abs(float64(y1-y0))))
	for i := 0; i <= steps; i++ {
		fraction := float64(i) / float64(max(1, steps))
		x := x0 + int(math.Round(fraction*float64(x1-x0)))
		y := y0 + int(math.Round(fraction*float64(y1-y0)))
		plotPoint(cells, x, y, down)
	}
}

func connectSamples(cells [][]plotCell, previous, current plotSample) {
	switch {
	case previous.down == current.down:
		plotLine(cells, previous.x, previous.y, current.x, current.y, current.down)
	case current.down:
		plotLine(cells, previous.x, previous.y, current.x-1, previous.y, false)
		plotLine(cells, current.x, previous.y, current.x, current.y, true)
	default:
		plotLine(cells, previous.x, previous.y, current.x-1, previous.y, true)
		plotLine(cells, current.x, previous.y, current.x, current.y, false)
	}
}

func plot(columns []bucket, height int, scale float64, join int, stillDown bool) [][]plotCell {
	cells := make([][]plotCell, height)
	for i := range cells {
		cells[i] = make([]plotCell, (len(columns)+1)/2)
	}
	zero := height*4 - 1
	previous := plotSample{x: -1}
	for x, col := range columns {
		down := col.outage != "" || col.count > col.valid
		if !down && col.valid == 0 {
			if col.unavailable {
				previous.x = -1
			}
			continue
		}
		current := plotSample{x: x, y: zero, down: down}
		if !down {
			ms := col.sum / float64(col.valid)
			current.y = zero - int(math.Round(ms/scale*float64(zero)))
		}
		if previous.x >= 0 && x-previous.x <= join {
			connectSamples(cells, previous, current)
		} else {
			plotPoint(cells, x, current.y, down)
		}
		previous = current
	}
	if stillDown && previous.x >= 0 && previous.down {
		plotLine(cells, previous.x, zero, len(columns)-1, zero, true)
	}
	return cells
}

func graph(columns []bucket, height int, scale float64, join int, color string, stillDown bool) []line {
	cells := plot(columns, height, scale, join, stillDown)
	rows := make([]line, 0, height)
	for y, pixels := range cells {
		rule, label := "│", ""
		zero := y == height-1
		switch {
		case zero:
			rule, label = "└", "0"
		case y == 0 || y == (height-1)/2 && height >= 5:
			rule = "┤"
			label = fmt.Sprintf("%.0f", scale*float64(height-1-y)/float64(height-1))
		}
		row := line{tint(fmt.Sprintf("  %5s %s", label, rule), muted)}
		rows = append(rows, append(row, plotRow(pixels, color, zero)...))
	}
	return rows
}

func plotRow(pixels []plotCell, normal string, zero bool) line {
	var row line
	var points strings.Builder
	var active string
	for _, pixel := range pixels {
		r, color := ' ', normal
		switch {
		case pixel.dots != 0:
			r = 0x2800 + pixel.dots
			if pixel.down {
				color = red
			}
		case zero:
			r, color = '⣀', grid
		}
		if color != active && points.Len() > 0 {
			row = append(row, tint(points.String(), active))
			points.Reset()
		}
		active = color
		points.WriteRune(r)
	}
	if points.Len() > 0 {
		row = append(row, tint(points.String(), active))
	}
	return row
}

func axis(start, end int64, width int) line {
	if width < 28 {
		from := time.Unix(start, 0).Local().Format("15:04")
		return line{tint("         "+fit(from, width-3)+"now", muted)}
	}
	step := (width - 3) / 4
	var b strings.Builder
	b.WriteString("         ")
	for i := 0; i < 4; i++ {
		value := time.Unix(start+(end-start)*int64(i)/4, 0).Local().Format("15:04")
		b.WriteString(fit(value, step))
	}
	b.WriteString(strings.Repeat(" ", width-step*4-3))
	b.WriteString("now")
	return line{tint(b.String(), muted)}
}

func (a *app) historyRows(width, height int) []line {
	rows := []line{a.rangeControls(width, 3)}
	if a.historyNote != "" && height >= 8 {
		rows = append(rows, notes(a.historyNote))
	}
	rows = append(rows, a.historyPlots(width, height-len(rows)-1)...)
	return append(rows, outageLegend())
}

func (a *app) historyPlots(width, height int) []line {
	split := height < 8 || width >= 132
	width4, width6 := width, width
	height4, height6 := height/2, height-height/2
	if split {
		width4 = (width - 1) / 2
		width6 = width - width4 - 1
		height4, height6 = height, height
	}
	start, end := a.now.Add(-periods[a.period]).Unix(), a.now.Unix()
	v4 := a.buckets(start, end, (width4-11)*2)[0]
	v6 := a.buckets(start, end, (width6-11)*2)[1]
	_, _, peak4 := bucketStats(v4)
	_, _, peak6 := bucketStats(v6)
	scale := latencyScale(max(peak4, peak6))
	left := a.latencyFrame(0, width4, height4, scale, start, end, v4)
	right := a.latencyFrame(1, width6, height6, scale, start, end, v6)
	if split {
		return joinFrames(left, right, width4)
	}
	return append(left, right...)
}

func (a *app) latencyFrame(family, width, height int, scale float64, start, end int64, columns []bucket) []line {
	count, loss, _ := bucketStats(columns)
	title := []string{"IPv4", "IPv6"}[family] + " · " + periodNames[a.period]
	color := []string{accent, violet}[family]
	summary := a.historyEmpty(family)
	if count > 0 {
		summary = fmt.Sprintf("%d samples · %.1f%% loss", count, loss)
	}
	chartHeight := min(13, height-2)
	var rows []line
	if height >= 7 {
		rows = append(rows, line{tint("  "+summary, color)})
		chartHeight = min(13, chartHeight-2)
	} else if height >= 5 {
		title += " · " + summary
	}
	join := max(1, len(columns)*330/int(end-start))
	p := [2]probe{a.live.V4, a.v6()}[family]
	health, _ := a.level(p)
	stillDown := a.stateNotice == "" && (a.live.LinkDown || health == "DOWN")
	rows = append(rows, graph(columns, chartHeight, scale, join, color, stillDown)...)
	if height >= 7 {
		rows = append(rows, axis(start, end, len(columns)/2))
	}
	return frame(width, title, rows)
}

func outageLegend() line {
	return line{tint("  ⣀⣀⣀ ", red), tint("0 during outage or failed probe", subtle)}
}

func (a *app) historyEmpty(family int) string {
	if family == 1 && a.stateNotice == "" && a.live.Probed && a.v6().NA {
		return probeDetail(a.v6(), "No IPv6 route to probe targets")
	}
	if !a.live.Probed && a.stateNotice == "" {
		return "Waiting for first sample"
	}
	return "No samples in this range"
}

func (a *app) rangeControls(width, y int) line {
	label := "  Latency · " + periodNames[a.period] + " · ms   "
	if width < 59 {
		label = "  Latency · ms   "
	}
	row := line{bold(label, accent)}
	_, w := cut(label, 100)
	x := w + 1
	for i, name := range periodNames {
		label := fmt.Sprintf(" %d %s ", i+1, name)
		chunk := tint(label, subtle)
		if a.period == i {
			chunk = cell{label, ink, active, true}
		}
		a.links = append(a.links, click{y, x, x + len(label) - 1, strconv.Itoa(i + 1)})
		row = append(row, chunk, txt(" "))
		x += len(label) + 1
	}
	return row
}

func configPath() string {
	root, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(root, "netwatch-tui", "devices.json")
}

func storeAlias(path, mac, name string) (map[string]string, error) {
	if path == "" {
		return nil, errors.New("device names folder unavailable")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	lock, err := acquireLock(path + ".lock")
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	aliases := make(map[string]string)
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &aliases); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	aliases = changeAlias(aliases, mac, name)
	return aliases, publishJSON(path, 0o600, aliases)
}

func changeAlias(aliases map[string]string, mac, name string) map[string]string {
	if aliases == nil {
		aliases = make(map[string]string)
	}
	if name == "" {
		delete(aliases, mac)
	} else {
		aliases[mac] = name
	}
	return aliases
}

func (a *app) deviceName(d device) string {
	for _, name := range []string{a.aliases[d.MAC], d.Hostname, d.Vendor} {
		if name != "" {
			return name
		}
	}
	return "Unknown"
}

func (a *app) deviceRows(width, height int) []line {
	count := len(a.live.Devices)
	title := fmt.Sprintf("LAN devices · %d", count)
	if count == 0 {
		return frame(width, title, []line{notes("No LAN devices reported")})
	}
	a.selection = min(a.selection, count-1)
	if a.edit && height < 11 {
		return frame(width, "Device label", a.deviceDetails(a.live.Devices[a.selection], height-2))
	}
	detailsHeight := 0
	if height >= 11 {
		detailsHeight = 6
	}
	visible := max(1, height-detailsHeight-3)
	start := min(max(0, a.selection-visible+1), max(0, count-visible))
	nameWidth := max(10, width-41)
	table := []line{notes("  " + fit("IP", 16) + fit("DEVICE", nameWidth) + fit("STATE", 12) + "SEEN")}
	for i := start; i < min(start+visible, count); i++ {
		table = append(table, a.deviceLine(i, nameWidth, 4+len(table)))
	}
	rows := frame(width, title, table)
	if detailsHeight > 0 {
		rows = append(rows, frame(width, "Device details", a.deviceDetails(a.live.Devices[a.selection], detailsHeight-2))...)
	}
	return rows
}

func (a *app) deviceDetails(d device, height int) []line {
	rows := []line{notes("  " + a.deviceName(d) + " · " + present(d.MAC))}
	if a.edit {
		rows = append(rows, line{bold("    Rename  ", accent), txt(string(a.draft) + "▏")})
	}
	rows = append(rows, notes("  Hostname  "+present(d.Hostname)+"    Vendor  "+present(d.Vendor)),
		notes("  First seen  "+date(d.FirstSeen)+"    Last seen  "+date(d.LastSeen)))
	return rows[:min(height, len(rows))]
}

func date(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("02 Jan 15:04:05")
}

func (a *app) deviceLine(i, nameWidth, y int) line {
	d := a.live.Devices[i]
	status, color := "Offline", muted
	if d.Online {
		status, color = "Unlabeled", yellow
		if d.IP == a.live.LocalIP {
			status, color = "Local", accent
		} else if a.aliases[d.MAC] != "" {
			status, color = "Known", green
		}
	}
	prefix, base := "    ", back
	if i == a.selection {
		prefix, base = "  › ", active
	}
	a.links = append(a.links, click{y, 1, 10000, "device:" + strconv.Itoa(i)})
	return line{{prefix, accent, base, true}, txt(fit(d.IP, 16)), txt(fit(a.deviceName(d), nameWidth)),
		tint(fit(status, 12), color), tint(age(a.now, d.LastSeen), subtle)}
}

func spark(values [][2]uint64, direction, width int, peak uint64) string {
	levels := []rune("▁▂▃▄▅▆▇█")
	var result strings.Builder
	result.WriteString(strings.Repeat(" ", max(0, width-len(values))))
	for _, sample := range values[max(0, len(values)-width):] {
		level := int(math.Round(float64(sample[direction]) * 7 / float64(max(1, peak))))
		result.WriteRune(levels[level])
	}
	return result.String()
}

func (a *app) trafficRows(width, height int) []line {
	title := "Traffic · " + present(a.live.Iface)
	if interval := a.live.TrafficInterval; interval != "" {
		title += " · Sample every " + interval
	}
	if a.prefs.Interval > 0 && a.prefs.Interval.String() != a.live.TrafficInterval {
		title += " → " + a.prefs.Interval.String()
	}
	counters := a.counterRows(width - 2)[1:]
	if height < 10 {
		one := line{tint("    ↓  ", accent), txt(a.speed(0)), tint("     ↑  ", violet), txt(a.speed(1))}
		rows := frame(width, title, []line{one})
		if height < 8 {
			total := notes("  Bytes · RX " + present(a.counter[0][0]) + " · TX " + present(a.counter[0][1]))
			return append(rows, frame(width, "Interface counters", []line{total})...)
		}
		return append(rows, frame(width, "Interface counters", counters[:height-5])...)
	}
	if height < 13 {
		one := line{tint("    ↓  ", accent), txt(a.speed(0)), tint("     ↑  ", violet), txt(a.speed(1))}
		return append(frame(width, title, []line{one}), frame(width, "Interface counters", counters)...)
	}
	var peak uint64
	for _, rates := range a.rates {
		peak = max(peak, rates[0], rates[1])
	}
	var rates []line
	for i, color := range []string{accent, violet} {
		rates = append(rates, line{bold("    "+[]string{"↓ Download   ", "↑ Upload     "}[i], color), txt(a.speed(i))})
		rates = append(rates, line{tint("    "+spark(a.rates, i, min(trafficSamples, width-8), peak), color)})
	}
	if height >= 14 {
		rates = append(rates, notes(fmt.Sprintf("  %d samples · shared peak %s", len(a.rates), rate(peak))))
	}
	return append(frame(width, title, rates), frame(width, "Interface counters", counters)...)
}

func (a *app) counterRows(width int) []line {
	column := min(20, (width-18)/2)
	label := fmt.Sprintf("    %-12s %*s %*s", "METRIC", column, "RX", column, "TX")
	rows := []line{heading("Interface counters"), {tint(label, subtle)}}
	for i, field := range []string{"Bytes", "Packets", "Errors", "Dropped"} {
		rows = append(rows, line{txt(fmt.Sprintf("    %-12s %*s %*s",
			field, column, present(a.counter[i][0]), column, present(a.counter[i][1])))})
	}
	return rows
}

func (a *app) networkRows(width, height int) []line {
	path := []line{notes("  LAN → Internet")}
	if a.live.VPN != "" {
		path[0] = notes("  LAN · VPN detected · Internet")
	} else if a.stateNotice != "" {
		path[0] = notes("Waiting for route data")
	}
	path = append(path, networkFields([][2]string{
		{"LAN interface", a.live.Iface}, {"Local IPv4", a.live.LocalIP},
		{"Local IPv6", a.localIPv6()}, {"Default gateway", a.live.Gateway},
		{"IPv6 interface", a.live.IPv6Interface}, {"IPv6 gateway", a.live.IPv6Gateway},
		{"Tunnel interface", optional(a.live.VPN, "None detected")},
		{"Device observation", a.discoveryMode()},
	})...)
	exit := networkFields([][2]string{
		{"Public IPv4", a.geoValue(a.live.Public4.IP, false)}, {"Public IPv6", a.geoValue(a.live.Public6.IP, true)},
		{"IPv4 exit", a.geoValue(a.live.Public4.description(), false)}, {"IPv6 exit", a.geoValue(a.live.Public6.description(), true)},
	})
	groups := [][]line{a.vpnReport(), path, exit, a.connection()[1:]}
	titles := []string{"VPN & bypass", "Network path", "Public addresses & exit", "Connection"}
	if height >= 35 {
		a.networkSection = 0
	}
	var rows []line
	for i := a.networkSection; i < len(groups); i++ {
		space := height - len(rows) - 2
		if space < 1 || len(rows) > 0 && len(groups[i]) > space {
			break
		}
		rows = append(rows, frame(width, titles[i], groups[i][:min(space, len(groups[i]))])...)
	}
	return rows
}

func networkFields(fields [][2]string) []line {
	var rows []line
	for _, field := range fields {
		rows = append(rows, line{tint("    "+fit(field[0], 24), subtle), txt(present(field[1]))})
	}
	return rows
}

func optional(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

func (a *app) geoValue(value string, ipv6 bool) string {
	switch {
	case value != "":
		return value
	case a.stateNotice != "":
		return "Waiting for daemon"
	case ipv6 && !a.live.Have6:
		return "No IPv6 route"
	case !a.live.GeoEnabled:
		return "Disabled (daemon --geo)"
	case !a.live.GeoChecked:
		return "Lookup pending"
	default:
		return "Lookup unavailable"
	}
}

func (a *app) localIPv6() string {
	if a.demo {
		return "2001:db8:40::12"
	}
	if a.stateNotice != "" {
		return ""
	}
	iface, err := net.InterfaceByName(optional(a.live.IPv6Interface, a.live.Iface))
	if err != nil {
		return "No IPv6 interface"
	}
	addrs, _ := iface.Addrs()
	var linkLocal string
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || !prefix.Addr().Is6() {
			continue
		}
		if prefix.Addr().IsGlobalUnicast() {
			return addr.String()
		}
		if prefix.Addr().IsLinkLocalUnicast() {
			linkLocal = addr.String() + " (link-local)"
		}
	}
	return optional(linkLocal, "No IPv6 address")
}

func eventLine(e event) line {
	color := subtle
	switch {
	case strings.Contains(e.Kind, "OFFLINE"), strings.Contains(e.Kind, "DOWN"):
		color = red
	case strings.Contains(e.Kind, "NEW"), strings.Contains(e.Kind, "CHANGE"):
		color = yellow
	case strings.Contains(e.Kind, "ONLINE"), strings.Contains(e.Kind, "UP"):
		color = green
	}
	return line{tint("    "+e.Time.Local().Format("15:04:05")+"  ", muted),
		bold(fit(e.Kind, 16), color), txt(e.Text)}
}

func (a *app) eventRows(width, height int) []line {
	events := a.live.Events
	visible := max(1, height-2)
	a.eventOffset = min(a.eventOffset, max(0, len(events)-visible))
	end := min(len(events), a.eventOffset+visible)
	if len(events) == 0 {
		return frame(width, "Events", []line{notes("No events reported")})
	}
	rows := make([]line, 0, end-a.eventOffset)
	for _, event := range events[a.eventOffset:end] {
		rows = append(rows, eventLine(event))
	}
	return frame(width, fmt.Sprintf("Events · %d–%d of %d", a.eventOffset+1, end, len(events)), rows)
}

func fillLine(row line, width int) line {
	result := make(line, 0, len(row)+1)
	bg := back
	if len(row) > 0 && row[0].bg != "" {
		bg = row[0].bg
	}
	for _, chunk := range row {
		value, size := cut(chunk.text, width)
		if value == "" {
			continue
		}
		chunk.text = value
		if chunk.bg == "" {
			chunk.bg = bg
		}
		result = append(result, chunk)
		width -= size
	}
	if width > 0 {
		result = append(result, cell{strings.Repeat(" ", width), ink, bg, false})
	}
	return result
}

func frame(width int, title string, rows []line) []line {
	label, size := cut(" "+title+" ", width-4)
	result := []line{{tint("┌─", grid), bold(label, accent), tint(strings.Repeat("─", width-3-size)+"┐", grid)}}
	for _, row := range rows {
		inside := append(line{tint("│", grid)}, fillLine(row, width-2)...)
		result = append(result, append(inside, tint("│", grid)))
	}
	return append(result, line{tint("└"+strings.Repeat("─", width-2)+"┘", grid)})
}

func joinFrames(left, right []line, leftWidth int) []line {
	rows := make([]line, max(len(left), len(right)))
	for i := range rows {
		row := []cell{txt(strings.Repeat(" ", leftWidth))}
		if i < len(left) {
			row = left[i]
		}
		rows[i] = append(append(line{}, row...), txt(" "))
		if i < len(right) {
			rows[i] = append(rows[i], right[i]...)
		}
	}
	return rows
}

func (a *app) navigation(width, y int) []line {
	size, extra := (width-len(pages)-1)/len(pages), (width-len(pages)-1)%len(pages)
	var upper, lower strings.Builder
	upper.WriteRune('┌')
	lower.WriteRune('└')
	row := line{tint("│", grid)}
	x := 2
	for i, page := range pages {
		span := size
		if i < extra {
			span++
		}
		label := fmt.Sprintf("%d %s", i+1, page)
		if len(label) > span {
			label = fmt.Sprintf("%d %s", i+1, []string{"Home", "Dev", "I/O", "Hist", "VPN", "Log", "Flow", "LAN"}[i])
		}
		left := max(0, (span-len(label))/2)
		label = fit(strings.Repeat(" ", left)+label, span)
		chunk := tint(label, subtle)
		if a.tab == i {
			chunk = cell{label, accent, active, true}
		}
		row = append(row, chunk, tint("│", grid))
		a.links = append(a.links, click{y, x, x + span - 1, "tab:" + strconv.Itoa(i)})
		x += span + 1
		rule := strings.Repeat("─", span)
		upper.WriteString(rule)
		lower.WriteString(rule)
		if i == len(pages)-1 {
			upper.WriteRune('┐')
			lower.WriteRune('┘')
		} else {
			upper.WriteRune('┬')
			lower.WriteRune('┴')
		}
	}
	return []line{{tint(upper.String(), grid)}, row, {tint(lower.String(), grid)}}
}

func (a *app) header(width int) line {
	health, color := a.health()
	name := "  netwatch"
	if a.demo {
		name += "  /  DEMO"
	}
	tag := "● " + health + "  "
	detail := "     " + present(a.live.Iface) + "  /  " + present(a.live.LocalIP)
	_, detailWidth := cut(detail, width)
	_, tagWidth := cut(tag, width)
	if len(name)+detailWidth+tagWidth+1 > width {
		detail, detailWidth = "", 0
	}
	return line{{name, ink, top, true}, tint(detail, subtle),
		txt(strings.Repeat(" ", max(1, width-len(name)-detailWidth-tagWidth))),
		bold(tag, color)}
}

func (a *app) shortcuts(width int) line {
	type shortcut struct{ key, action string }
	keys := []shortcut{{"Tab", "Next"}, {"q", "Exit"}}
	switch {
	case a.edit:
		keys = []shortcut{{"Enter", "Save"}, {"Esc", "Cancel"}}
	case a.overlay == "widgets":
		keys = []shortcut{{"↑/↓", "Select"}, {"Space", "Toggle"}, {"Esc", "Back"}}
	case a.overlay == "help":
		keys = []shortcut{{"↑/↓", "Scroll"}, {"Esc", "Back"}, {"q", "Exit"}}
	case a.flowDetail != nil && a.tab == 6:
		keys = []shortcut{{"←/→", "End"}, {"r", "Name"}, {"g", "Country"}, {"Esc", "Back"}}
	case a.tab == 2:
		keys = append(keys, shortcut{"+/-", "Interval"}, shortcut{"0", "Default"})
	case a.tab == 6:
		keys = append(keys, shortcut{"↑/↓", "Select"}, shortcut{"Enter", "Details"})
	case a.tab == 7:
		keys = append(keys, shortcut{"↑/↓", "Scroll"})
	case a.tab == 3:
		keys = append(keys, shortcut{"←/→", "Range"}, shortcut{"1–4", "Select range"})
	case a.tab == 1:
		keys = append(keys, shortcut{"↑/↓", "Select"}, shortcut{"e", "Rename"})
	case a.tab == 4:
		keys = append(keys, shortcut{"↑/↓", "Sections"})
	case a.tab == 5:
		keys = append(keys, shortcut{"↑/↓", "Scroll"})
	default:
		keys = append(keys, shortcut{"w", "Widgets"}, shortcut{"v", "IPv6"})
	}
	if a.overlay == "" && !a.edit {
		keys = append(keys, shortcut{"?", "Help"})
	}
	clock := a.now.Format("15:04:05") + "  "
	available := width - len(clock)
	row := line{txt("  ")}
	used := 2
	for _, key := range keys {
		_, size := cut(key.key+" "+key.action, 100)
		if used+size > available {
			break
		}
		row = append(row, bold(key.key, accent), tint(" "+key.action, subtle), txt("    "))
		used += size + 4
	}
	if a.notice != "" && used < available {
		row = append(row, tint(a.notice, yellow))
	}
	return append(fillLine(row, available), tint(clock, muted))
}

func (a *app) body(width, height int) []line {
	if a.overlay != "" {
		return a.overlayRows(width, height)
	}
	switch a.tab {
	case 1:
		return a.deviceRows(width, height)
	case 2:
		return a.trafficRows(width, height)
	case 3:
		return a.historyRows(width, height)
	case 4:
		return a.networkRows(width, height)
	case 5:
		return a.eventRows(width, height)
	case 6:
		return a.flowRows(width, height)
	case 7:
		return a.lanRows(width, height)
	default:
		return a.overview(width, height)
	}
}

func (a *app) render(width, height int) string {
	a.links = a.links[:0]
	if width < 52 || height < 12 {
		return "\x1b[H\x1b[2J" + "Resize to at least 52 × 12 · q Exit"
	}
	status := "Daemon live · updated " + age(a.now, a.live.Updated) + " ago"
	switch {
	case a.stateNotice != "":
		status = a.stateNotice
	case a.demo:
		status = "Sample data"
	case a.live.LinkDown:
		status = "Link down · no active route or carrier"
	}
	rows := []line{a.header(width), notes(status)}
	bodyHeight := height - 6
	body := a.body(width, bodyHeight)
	rows = append(rows, body...)
	for len(rows) < height-4 {
		rows = append(rows, nil)
	}
	rows = append(rows, a.shortcuts(width))
	rows = append(rows, a.navigation(width, height-1)...)
	var out strings.Builder
	for i, row := range rows {
		fmt.Fprintf(&out, "\x1b[%d;1H", i+1)
		printLine(&out, row, width)
	}
	return out.String()
}

func seedDemo(a *app) {
	a.live = live{Updated: a.now, Probed: true, Have6: true, Iface: "wlan0", TrafficInterval: "1s",
		Gateway: "192.168.1.1", LocalIP: "192.168.1.12", VPN: "wg0",
		GW: probe{OK: true, Avg: 1.3, Jitter: 0.4},
		V4: probe{OK: true, Avg: 23, Jitter: 4},
		V6: probe{OK: true, Avg: 87, Jitter: 31, Loss: 2.4},
		RX: 2392000, TX: 393216}
	a.live.Devices = []device{
		{"192.168.1.1", "02:22:05:00:00:01", "router", "Routerboard", a.now.Add(-120 * time.Hour), a.now.Add(-2 * time.Second), true},
		{"192.168.1.12", "02:22:05:00:00:12", "thinkpad", "Lenovo", a.now.Add(-42 * time.Hour), a.now, true},
		{"192.168.1.20", "02:22:05:00:00:20", "phone", "Apple", a.now.Add(-3 * time.Hour), a.now.Add(-8 * time.Second), true},
		{"192.168.1.24", "02:22:05:00:00:24", "", "", a.now.Add(-12 * time.Second), a.now.Add(-12 * time.Second), true},
		{"192.168.1.37", "02:22:05:00:00:37", "printer", "", a.now.Add(-84 * time.Hour), a.now.Add(-64 * time.Minute), false},
	}
	a.aliases[a.live.Devices[0].MAC] = "Home router"
	a.aliases[a.live.Devices[2].MAC] = "Phone"
	a.live.Events = []event{
		{a.now.Add(-12 * time.Second), "NEW HOST", "192.168.1.24  ·  02:22:05:00:00:24"},
		{a.now.Add(-3 * time.Minute), "IP CHANGED", "Phone  ·  192.168.1.21 → 192.168.1.20"},
		{a.now.Add(-11 * time.Minute), "IPv6 UP", "External IPv6 check recovered"},
	}
	for i := 2880; i >= 0; i-- {
		t := float64(i)
		v4 := 23 + 5*math.Sin(t/6) + 3*math.Cos(t/2.5) + 22*math.Exp(-math.Pow((t-27)/3.6, 2))
		v6 := 37 + 8*math.Sin(t/9) + 4*math.Cos(t/5) + 41*math.Exp(-math.Pow((t-2)/4.5, 2))
		point := sample{T: a.now.Add(-time.Duration(i) * 30 * time.Second).Unix(), A: v4, B: v6}
		switch {
		case i >= 39 && i <= 43:
			point.AL, point.BL, point.Outage = -1, -1, linkDown
		case i >= 11 && i <= 16:
			point.AL, point.BL, point.Outage = 100, 100, internetDown
		}
		if i >= 29 && i <= 31 {
			point.B, point.BL = 0, 100
		}
		a.history = append(a.history, point)
	}
	for i := 0; i < 120; i++ {
		rate := 1 + math.Sin(float64(i)/8)
		a.rates = append(a.rates, [2]uint64{uint64(rate * 1200000), uint64(rate * 200000)})
	}
	a.counter = [4][2]string{{"1284601081", "250408071"}, {"1280224", "698419"}, {"0", "0"}, {"7", "0"}}
	a.live.VPNInterfaces = []string{"wg0"}
	a.live.VPNPeers = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.44:51820")}
	a.live.IPv4Path, a.live.IPv6Path = "wg0", "wlan0"
	a.live.Links = []lanLink{
		{Name: "wlan0", Index: 3, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.12/24"), netip.MustParsePrefix("2001:db8:40::12/64")}},
		{Name: "wg0", Index: 6, Tunnel: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.64.0.2/32")}},
	}
	for i, entry := range [][2]string{
		{"10.64.0.2:54180", "1.1.1.1:443"}, {"192.168.1.12:54181", "198.51.100.44:51820"},
		{"192.168.1.12:54182", "8.8.8.8:53"}, {"192.168.1.45:445", "192.168.1.12:54183"},
	} {
		key := flowKey{Source: netip.MustParseAddrPort(entry[0]), Destination: netip.MustParseAddrPort(entry[1]), Protocol: 6, Interface: 3, Direction: outgoing}
		switch i {
		case 0:
			key.Interface = 6
		case 1, 2:
			key.Protocol = 17
		case 3:
			key.Direction = incoming
		}
		a.flows = append(a.flows, flow{flowKey: key, Bytes: uint64(1280000 / (i + 1)), Rate: uint64(125000 / (i + 1)), Last: a.now})
	}
	a.flowInfo = "Observed IP headers · sample data"

}

func terminal(fd uintptr, request uint, target unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(request), uintptr(target))
	if errno != 0 {
		return errno
	}
	return nil
}

func terminalSize() (int, int) {
	var size struct{ rows, cols, x, y uint16 }
	if terminal(os.Stdout.Fd(), syscall.TIOCGWINSZ, unsafe.Pointer(&size)) != nil {
		return 0, 0
	}
	return min(int(size.cols), 512), min(int(size.rows), 256)
}

func enterTerminal() (func(), error) {
	fd := os.Stdin.Fd()
	var old syscall.Termios
	if err := terminal(fd, syscall.TCGETS, unsafe.Pointer(&old)); err != nil {
		return nil, errors.New("A terminal is required")
	}
	if w, _ := terminalSize(); w == 0 {
		return nil, errors.New("Terminal size unavailable")
	}
	raw := old
	raw.Lflag &^= syscall.ICANON | syscall.ECHO | syscall.IEXTEN
	raw.Iflag &^= syscall.IXON | syscall.ICRNL
	raw.Cc[syscall.VMIN], raw.Cc[syscall.VTIME] = 0, 1
	if err := terminal(fd, syscall.TCSETS, unsafe.Pointer(&raw)); err != nil {
		return nil, err
	}
	fmt.Print("\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[?1000h\x1b[?1006h")
	return func() {
		fmt.Print("\x1b[0m\x1b[?1006l\x1b[?1000l\x1b[?7h\x1b[?25h\x1b[?1049l")
		_ = terminal(fd, syscall.TCSETS, unsafe.Pointer(&old))
	}, nil
}

func readKeys(keys chan<- string) {
	defer close(keys)
	var pending []byte
	buf := make([]byte, 256)
	for {
		n, err := syscall.Read(int(os.Stdin.Fd()), buf)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return
		}
		pending = append(pending, buf[:n]...)
		for len(pending) > 0 {
			key, size := decodeKey(pending, n == 0)
			if size == 0 {
				break
			}
			pending = pending[size:]
			if key != "" {
				keys <- key
			}
		}
	}
}

func decodeKey(data []byte, timedOut bool) (string, int) {
	if data[0] != 27 {
		r, n := utf8.DecodeRune(data)
		if !utf8.FullRune(data) && !timedOut {
			return "", 0
		}
		return string(r), n
	}
	if len(data) >= 2 && data[1] == 'O' {
		if len(data) >= 3 {
			return string(data[:3]), 3
		}
		if !timedOut {
			return "", 0
		}
		return "\x1b", len(data)
	}
	if len(data) >= 2 && data[1] == '[' {
		for i := 2; i < min(len(data), 40); i++ {
			if data[i] >= 0x40 && data[i] <= 0x7e {
				return string(data[:i+1]), i + 1
			}
		}
		if len(data) >= 40 || timedOut {
			return "", len(data)
		}
		return "", 0
	}
	if len(data) > 1 || timedOut {
		return "\x1b", 1
	}
	return "", 0
}

func (a *app) mouse(key string) string {
	if !strings.HasSuffix(key, "M") {
		return ""
	}
	fields := strings.Split(key[3:len(key)-1], ";")
	if len(fields) != 3 {
		return ""
	}
	button, err := strconv.Atoi(fields[0])
	if err != nil {
		return ""
	}
	switch button {
	case 64:
		return "\x1b[A"
	case 65:
		return "\x1b[B"
	case 0:
		x, _ := strconv.Atoi(fields[1])
		y, _ := strconv.Atoi(fields[2])
		for _, link := range a.links {
			if y == link.y && x >= link.start && x <= link.end {
				return link.key
			}
		}
	}
	return ""
}

func (a *app) editKey(key string) {
	switch key {
	case "\x1b":
		a.edit = false
	case "\r", "\n":
		a.finishEdit()
	case "\x7f", "\b":
		a.draft = a.draft[:max(0, len(a.draft)-1)]
	default:
		if len(a.draft) < 60 && utf8.RuneCountInString(key) == 1 {
			r, _ := utf8.DecodeRuneInString(key)
			if unicode.IsPrint(r) {
				a.draft = append(a.draft, r)
			}
		}
	}
}

func (a *app) finishEdit() {
	name := strings.TrimSpace(string(a.draft))
	if a.demo {
		a.aliases = changeAlias(a.aliases, a.deviceMAC, name)
	} else {
		updated, err := storeAlias(a.aliasPath, a.deviceMAC, name)
		if err != nil {
			a.notice = "Could not save device name · " + err.Error()
			return
		}
		a.aliases = updated
	}
	a.edit = false
}

func (a *app) handleKey(key string) bool {
	a.notice = ""
	if strings.HasPrefix(key, "\x1b[<") {
		if a.edit {
			return false
		}
		key = a.mouse(key)
	}
	if a.edit {
		a.editKey(key)
		return false
	}
	switch {
	case key == "q" || key == "\x04":
		return true
	case key == "?" || key == "\x1bOP" || key == "\x1b[11~":
		if a.overlay == "help" {
			a.overlay = ""
		} else {
			a.overlay, a.overlayScroll = "help", 0
		}
		return false
	}
	if a.overlay != "" {
		a.overlayKey(key)
		return false
	}
	if a.tab == 6 && a.flowKey(key) {
		return false
	}
	switch {
	case a.tab == 2 && (key == "+" || key == "=" || key == "-" || key == "0"):
		a.changeInterval(key)
	case a.tab == 0 && key == "w":
		a.overlay, a.overlayScroll = "widgets", 0
	case a.tab == 0 && (key == "v" || key == "V"):
		widget := "ipv6"
		if key == "V" {
			widget = "ipv4"
		}
		a.toggleWidget(widget)
	case key == "\t":
		a.tab = (a.tab + 1) % len(pages)
	case key == "\x1b[Z":
		a.tab = (a.tab + len(pages) - 1) % len(pages)
	case strings.HasPrefix(key, "tab:"):
		a.tab, _ = strconv.Atoi(strings.TrimPrefix(key, "tab:"))
	case key == "\x1b[A":
		a.move(-1)
	case key == "\x1b[B":
		a.move(1)
	case a.tab == 3 && key == "\x1b":
		a.tab = 0
	case a.tab == 3 && key == "\x1b[D":
		a.period = (a.period + len(periods) - 1) % len(periods)
	case a.tab == 3 && key == "\x1b[C":
		a.period = (a.period + 1) % len(periods)
	case a.tab == 3 && len(key) == 1 && key[0] >= '1' && key[0] <= '4':
		a.period = int(key[0] - '1')
	case len(key) == 1 && key[0] >= '1' && key[0] <= '8':
		a.tab = int(key[0] - '1')
	case strings.HasPrefix(key, "device:"):
		a.selection, _ = strconv.Atoi(strings.TrimPrefix(key, "device:"))
	case a.tab == 1 && key == "e":
		a.startEdit()
	}
	return false
}

func (a *app) move(step int) {
	if a.tab == 1 {
		a.selection = max(0, min(len(a.live.Devices)-1, a.selection+step))
	}
	if a.tab == 4 {
		a.networkSection = min(3, max(0, a.networkSection+step))
	}
	if a.tab == 5 {
		a.eventOffset = max(0, a.eventOffset+step)
	}
	if a.tab == 6 && a.flowDetail == nil {
		a.flowSelection = max(0, min(len(a.flows)-1, a.flowSelection+step))
	}
	if a.tab == 7 {
		a.lanScroll = max(0, a.lanScroll+step)
	}
}

func (a *app) startEdit() {
	if a.selection >= len(a.live.Devices) {
		return
	}
	d := a.live.Devices[a.selection]
	if d.MAC == "" {
		a.notice = "Device MAC unavailable"
		return
	}
	a.edit, a.deviceMAC, a.draft = true, d.MAC, []rune(a.aliases[d.MAC])
}

func run(opt options) error {
	restore, err := enterTerminal()
	if err != nil {
		return err
	}
	defer restore()
	a := app{options: opt, now: time.Now(), aliasPath: configPath(), aliases: make(map[string]string)}
	if opt.demo {
		seedDemo(&a)
	} else {
		raw, _ := os.ReadFile(a.aliasPath)
		_ = json.Unmarshal(raw, &a.aliases)
	}
	a.resolve = make(chan endpointInfo, 1)
	a.endpointDetails = make(map[netip.Addr]endpointInfo)
	if opt.demo {
		addr := netip.MustParseAddr("1.1.1.1")
		a.endpointDetails[addr] = endpointInfo{Address: addr, Name: "one.one.one.one", Country: "Sample country data"}
	}
	a.loadPreferences()
	keys := make(chan string, 32)
	go readKeys(keys)
	return a.loop(keys)
}

func (a *app) loop(keys <-chan string) error {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGWINCH, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	a.refresh()
	for {
		w, h := terminalSize()
		if _, err := fmt.Print(a.render(w, h)); err != nil {
			return err
		}
		select {
		case key, ok := <-keys:
			previous := a.tab
			if !ok || a.handleKey(key) {
				return nil
			}
			if a.tab != previous {
				a.flowDetail = nil
				if !a.demo {
					a.refreshFlows()
				}
			}
			if a.tab == 2 && previous != a.tab && !a.demo {
				a.updateCounters()
			}
		case info := <-a.resolve:
			if len(a.endpointDetails) >= 128 {
				clear(a.endpointDetails)
			}
			a.endpointDetails[info.Address] = info
			a.resolving = false
		case <-tick.C:
			a.refresh()
		case sig := <-signals:
			if sig != syscall.SIGWINCH {
				return nil
			}
		}
	}
}

type controlTarget struct {
	addr netip.Addr
	port uint16
}

type publicIP struct {
	IP, City, Region, Country, Org string
}

func (p publicIP) description() string {
	var parts []string
	for _, part := range []string{p.City, p.Region, p.Country, p.Org} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, " · ")
}

type monitorConfig struct {
	state, history              string
	fast, idle, trafficInterval time.Duration
	v4, v6                      []controlTarget
	geo, tcp                    bool
	vpnPeers                    []netip.AddrPort
	noFlows                     bool
}

type route struct {
	iface   string
	gateway netip.Addr
	metric  uint64
}

type probeResult struct {
	gateway, v4, v6 probe
	updated         time.Time
	routeVersion    uint64
}

type monitor struct {
	config                                     monitorConfig
	state                                      live
	hosts                                      map[string]device
	names                                      map[string]string
	vendors                                    map[string]string
	lastProbe, lastSave, lastActivity, lastGeo time.Time
	lastTraffic                                time.Time
	bytes                                      [2]uint64
	arpFD                                      int

	historyDay              string
	probing, geoBusy, dirty bool
	routeVersion            uint64
	previousRoutes          [2]route
	capture                 *packetCapture
}

func parseTargets(list string, ipv6 bool) ([]controlTarget, error) {
	var result []controlTarget
	for _, value := range strings.Split(list, ",") {
		value = strings.TrimSpace(value)
		addr, err := netip.ParseAddr(value)
		port := uint16(443)
		if err != nil {
			endpoint, parseErr := netip.ParseAddrPort(value)
			if parseErr != nil || endpoint.Port() == 0 {
				return nil, fmt.Errorf("invalid probe target %q", value)
			}
			addr, port = endpoint.Addr(), endpoint.Port()
		}
		if addr.Is4In6() || addr.Is6() != ipv6 || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, fmt.Errorf("invalid address family or scope for probe target %q", value)
		}
		result = append(result, controlTarget{addr, port})
	}
	if len(result) > 4 {
		return nil, errors.New("use at most four probe targets per address family")
	}
	return result, nil
}

func daemonCommand(args []string) error {
	var cfg monitorConfig
	flags := flag.NewFlagSet("netwatch daemon", flag.ContinueOnError)
	flags.StringVar(&cfg.state, "state", statePath, "Live state file")
	flags.StringVar(&cfg.history, "history", historyPath, "Latency history file")
	v4 := flags.String("ipv4", "1.1.1.1,8.8.8.8", "IPv4 probe targets, optionally IP:port")
	v6 := flags.String("ipv6", "2606:4700:4700::1111,2001:4860:4860::8888", "IPv6 probe targets, optionally [IP]:port")
	flags.DurationVar(&cfg.fast, "fast", 30*time.Second, "Probe interval with a live client")
	flags.DurationVar(&cfg.idle, "idle", 5*time.Minute, "Probe interval without clients")
	peers := flags.String("vpn-peers", "", "Known VPN transport endpoints, comma-separated IP:port")
	flags.BoolVar(&cfg.noFlows, "no-flow-capture", false, "Disable the privileged interface flow collector")
	flags.DurationVar(&cfg.trafficInterval, "traffic-interval", time.Second, "Interval between RX/TX counter reads (250ms to 1m)")
	flags.BoolVar(&cfg.geo, "geo", false, "Look up public IP and approximate exit location via ipinfo.io")
	flags.BoolVar(&cfg.tcp, "tcp", false, "Use TCP probes even when ICMP is available")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 || cfg.fast < time.Second || cfg.idle < cfg.fast {
		return errors.New("invalid daemon arguments or probe intervals")
	}
	if cfg.trafficInterval < 250*time.Millisecond || cfg.trafficInterval > time.Minute {
		return errors.New("traffic interval must be between 250ms and 1m")
	}
	var err error
	if cfg.vpnPeers, err = parseVPNPeers(*peers); err != nil {
		return err
	}
	if cfg.v4, err = parseTargets(*v4, false); err != nil {
		return err
	}
	if cfg.v6, err = parseTargets(*v6, true); err != nil {
		return err
	}
	return runDaemon(cfg)
}

func readRoutes() (route, route) {
	var v4, v6 route
	if raw, err := os.ReadFile("/proc/net/route"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
				continue
			}
			flags, _ := strconv.ParseUint(f[3], 16, 32)
			metric, err := strconv.ParseUint(f[6], 10, 64)
			gw, gwErr := strconv.ParseUint(f[2], 16, 32)
			if err == nil && gwErr == nil && flags&1 != 0 && (v4.iface == "" || metric < v4.metric) {
				var ip [4]byte
				binary.LittleEndian.PutUint32(ip[:], uint32(gw))
				v4 = route{f[0], netip.AddrFrom4(ip), metric}
			}
		}
	}
	if raw, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) < 10 || f[1] != "00" || strings.Trim(f[0], "0") != "" || f[9] == "lo" {
				continue
			}
			flags, _ := strconv.ParseUint(f[8], 16, 32)
			metric, err := strconv.ParseUint(f[5], 16, 64)
			ip, ipErr := hexIPv6(f[4])
			if err == nil && ipErr == nil && flags&1 != 0 && flags&0x200 == 0 &&
				(v6.iface == "" || metric < v6.metric) {
				v6 = route{f[9], ip, metric}
			}
		}
	}
	return v4, v6
}

// A UDP connect queries the kernel route without sending a datagram.
func routeForTargets(fallback route, targets []controlTarget) route {
	for _, target := range targets {
		endpoint := netip.AddrPortFrom(target.addr, target.port)
		conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(endpoint))
		if err != nil {
			continue
		}
		local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		_ = conn.Close()
		if iface := interfaceForIP(local); iface != "" {
			if iface == fallback.iface {
				return fallback
			}
			return route{iface: iface}
		}
	}
	return fallback
}

func interfaceForIP(address netip.Addr) string {
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err == nil && prefix.Addr() == address.WithZone("") {
				return iface.Name
			}
		}
	}
	return ""
}

func hexIPv6(s string) (netip.Addr, error) {
	if len(s) != 32 {
		return netip.Addr{}, errors.New("invalid IPv6 length")
	}
	var bytes [16]byte
	_, err := hex.Decode(bytes[:], []byte(s))
	return netip.AddrFrom16(bytes), err
}

func tunnel(iface string) bool {
	for _, prefix := range []string{"tun", "tap", "wg", "tailscale", "zt", "vpn", "ipsec", "ppp"} {
		if strings.HasPrefix(iface, prefix) {
			return true
		}
	}
	return false
}

func interfaceIP(name string) string {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, _ := iface.Addrs()
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Addr().Is4() {
			return prefix.Addr().String()
		}
	}
	return ""
}

func gatewayIP(r route) netip.Addr {
	if !r.gateway.IsValid() || r.gateway.IsUnspecified() {
		return netip.Addr{}
	}
	if r.gateway.Is6() && r.gateway.IsLinkLocalUnicast() {
		return r.gateway.WithZone(r.iface)
	}
	return r.gateway
}

func (m *monitor) updateRoute(now time.Time) (route, route) {
	v4, v6 := readRoutes()
	if v4.iface == "" {
		v4 = routeForTargets(v4, m.config.v4)
	}
	v6 = routeForTargets(v6, m.config.v6)
	routes := [2]route{v4, v6}
	if routes != m.previousRoutes {
		m.previousRoutes = routes
		m.routeVersion++
		m.lastProbe = time.Time{}
		m.state.Probed = false
	}
	iface := v4.iface
	if iface == "" {
		iface = v6.iface
	}
	m.state.VPN = ""
	if ifaces, err := net.Interfaces(); err == nil {
		for _, candidate := range ifaces {
			if candidate.Flags&net.FlagUp == 0 {
				continue
			}
			if tunnel(candidate.Name) && m.state.VPN == "" {
				m.state.VPN = candidate.Name
			}
			if tunnel(iface) && !tunnel(candidate.Name) && candidate.Flags&net.FlagLoopback == 0 &&
				interfaceIP(candidate.Name) != "" {
				iface = candidate.Name
			}
		}
	}
	if iface != m.state.Iface {
		m.state.Iface, m.lastTraffic = iface, time.Time{}
		m.state.TrafficSamples = nil
		m.state.RX, m.state.TX = 0, 0
		m.lastProbe = time.Time{}
		m.state.Probed = false
		m.openARP(iface)
	}
	m.state.LocalIP = interfaceIP(iface)
	m.state.Gateway, m.state.IPv6Gateway = addressLabel(gatewayIP(v4)), addressLabel(gatewayIP(v6))
	m.state.Have6, m.state.IPv6Interface = v6.iface != "", v6.iface
	m.updateTopology()
	if iface != "" && m.state.LocalIP != "" {
		if link, err := net.InterfaceByName(iface); err == nil && len(link.HardwareAddr) == 6 {
			m.observe(now, m.state.LocalIP, link.HardwareAddr.String(), true)
		}
	}
	return v4, v6
}

func addressLabel(addr netip.Addr) string {
	if addr.IsValid() {
		return addr.String()
	}
	return ""
}

func icmpChecksum(packet []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(packet); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i : i+2]))
	}
	for sum>>16 > 0 {
		sum = (sum & 65535) + sum>>16
	}
	return ^uint16(sum)
}

func echo(ctx context.Context, address netip.Addr) (float64, error) {
	name, request, reply := "ip4:icmp", byte(8), byte(0)
	if address.Is6() {
		name, request, reply = "ip6:ipv6-icmp", 128, 129
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, name, address.String())
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	packet := make([]byte, 24)
	packet[0] = request
	if _, err := rand.Read(packet[4:]); err != nil {
		return 0, err
	}
	if address.Is4() {
		binary.BigEndian.PutUint16(packet[2:4], icmpChecksum(packet))
	}
	start := time.Now()
	if _, err := conn.Write(packet); err != nil {
		return 0, err
	}
	return readEcho(conn.(*net.IPConn), packet, reply, start)
}

func readEcho(conn *net.IPConn, request []byte, reply byte, start time.Time) (float64, error) {
	var response [2048]byte
	for {
		n, _, err := conn.ReadFromIP(response[:])
		if err != nil {
			return 0, err
		}
		if n >= len(request) && response[0] == reply && response[1] == 0 &&
			bytes.Equal(response[4:len(request)], request[4:]) {
			return float64(time.Since(start)) / float64(time.Millisecond), nil
		}
	}
}

func tcpProbe(ctx context.Context, target controlTarget) (float64, error) {
	start := time.Now()
	endpoint := netip.AddrPortFrom(target.addr, target.port)
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return 0, err
	}
	conn.Close()
	return float64(time.Since(start)) / float64(time.Millisecond), nil
}

func measureTarget(ctx context.Context, target controlTarget, forceTCP, gateway bool) probe {
	return measureTargetWith(ctx, target, forceTCP, gateway, echo, tcpProbe)
}

func measureTargetWith(ctx context.Context, target controlTarget, forceTCP, gateway bool,
	icmp func(context.Context, netip.Addr) (float64, error),
	tcp func(context.Context, controlTarget) (float64, error)) probe {
	if !forceTCP {
		result := measureSeries(ctx, "ICMP", func(ctx context.Context) (float64, error) {
			return icmp(ctx, target.addr)
		})
		if result.OK || gateway || ctx.Err() != nil {
			return result
		}
	}
	if gateway {
		return probe{NA: true, Reason: "ICMP disabled by daemon --tcp"}
	}
	return measureSeries(ctx, "TCP", func(ctx context.Context) (float64, error) {
		return tcp(ctx, target)
	})
}

func measureSeries(ctx context.Context, method string, attempt func(context.Context) (float64, error)) probe {
	const attempts = 3
	var sum, jitter, previous float64
	var count int
	var lastErr error
	for i := 0; i < attempts && ctx.Err() == nil; i++ {
		try, cancel := context.WithTimeout(ctx, 850*time.Millisecond)
		ms, err := attempt(try)
		cancel()
		if err != nil {
			lastErr = err
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
				return probe{NA: true, Loss: 100, Reason: method + " permission denied"}
			}
			continue
		}
		sum += ms
		if count > 0 {
			jitter += math.Abs(ms - previous)
		}
		count++
		previous = ms
	}
	if count == 0 {
		return probe{Loss: 100, Method: method, Reason: probeError(lastErr)}
	}
	return probe{OK: true, Method: method, Loss: 100 * float64(attempts-count) / attempts,
		Avg: sum / float64(count), Jitter: jitter / float64(max(1, count-1))}
}

func probeError(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "No route to target"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Connection refused"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "Timed out"
	default:
		if err != nil {
			return err.Error()
		}
		return "No reply"
	}
}

func measureFamily(ctx context.Context, targets []controlTarget, tcp bool) probe {
	results := make(chan probe, len(targets))
	for _, target := range targets {
		go func() { results <- measureTarget(ctx, target, tcp, false) }()
	}
	best := probe{Loss: 101}
	for range targets {
		p := <-results
		if p.Loss < best.Loss || p.Loss == best.Loss && (best.NA && !p.NA || p.NA == best.NA && p.Avg < best.Avg) {
			best = p
		}
	}
	return best
}

func collectProbes(ctx context.Context, cfg monitorConfig, v4, v6 route) probeResult {
	out4, out6, outGW := make(chan probe, 1), make(chan probe, 1), make(chan probe, 1)
	go func() { out4 <- measureFamily(ctx, cfg.v4, cfg.tcp) }()
	go func() {
		if v6.iface == "" {
			out6 <- probe{NA: true, Reason: "No IPv6 route to probe targets"}
		} else {
			out6 <- measureFamily(ctx, cfg.v6, cfg.tcp)
		}
	}()
	go func() {
		gw := gatewayIP(v4)
		if !gw.IsValid() {
			gw = gatewayIP(v6)
		}
		if !gw.IsValid() {
			outGW <- probe{NA: true, Reason: "No default gateway found"}
		} else {
			outGW <- measureTarget(ctx, controlTarget{addr: gw}, cfg.tcp, true)
		}
	}()
	result := probeResult{gateway: <-outGW, v4: <-out4, v6: <-out6}
	result.updated = time.Now()
	return result
}

func (m *monitor) openARP(iface string) {
	if m.arpFD >= 0 {
		_ = syscall.Close(m.arpFD)
		m.arpFD = -1
	}
	m.state.ARP = false
	link, err := net.InterfaceByName(iface)
	if err != nil || len(link.HardwareAddr) != 6 {
		return
	}
	protocol := uint16(0)
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&protocol))[:], 0x0806)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		return
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: protocol, Ifindex: link.Index}); err != nil {
		syscall.Close(fd)
		return
	}
	m.arpFD, m.state.ARP = fd, true
}

func parseARP(packet []byte) (string, string, bool) {
	if len(packet) < 28 || !bytes.Equal(packet[:6], []byte{0, 1, 8, 0, 6, 4}) ||
		packet[6] != 0 || (packet[7] != 1 && packet[7] != 2) {
		return "", "", false
	}
	hw := net.HardwareAddr(packet[8:14])
	ip := netip.AddrFrom4([4]byte(packet[14:18]))
	if hw[0]&1 != 0 || bytes.Equal(hw, []byte{0, 0, 0, 0, 0, 0}) || ip.IsUnspecified() || ip.IsMulticast() {
		return "", "", false
	}
	return ip.String(), hw.String(), true
}

func (m *monitor) drainARP(now time.Time) {
	if m.arpFD < 0 {
		return
	}
	var packet [256]byte
	for range 256 {
		n, _, err := syscall.Recvfrom(m.arpFD, packet[:], syscall.MSG_DONTWAIT)
		if err != nil {
			return
		}
		if ip, mac, ok := parseARP(packet[:n]); ok {
			m.observe(now, ip, mac, false)
		}
	}
}

func (m *monitor) readNeighbors(now time.Time) {
	iface, err := net.InterfaceByName(m.state.Iface)
	if err != nil {
		return
	}
	raw, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_INET)
	if err != nil {
		m.readARPCache(now)
		return
	}
	messages, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return
	}
	for _, message := range messages {
		m.observeNeighbor(now, iface.Index, message)
	}
}

func (m *monitor) observeNeighbor(now time.Time, iface int, msg syscall.NetlinkMessage) {
	const freshNeighbor = 0x02 | 0x80 // NUD_REACHABLE or NUD_PERMANENT
	data := msg.Data
	if msg.Header.Type != syscall.RTM_NEWNEIGH || len(data) < 12 ||
		data[0] != syscall.AF_INET || int(binary.NativeEndian.Uint32(data[4:8])) != iface {
		return
	}
	state := binary.NativeEndian.Uint16(data[8:10])
	ip, mac := neighborAttrs(data[12:])
	if ip == "" || mac == "" {
		return
	}
	if state&freshNeighbor != 0 {
		m.observe(now, ip, mac, false)
	} else if _, known := m.hosts[mac]; !known && state&(0x04|0x08|0x10) != 0 {
		m.observe(now, ip, mac, false)
	}
}

func neighborAttrs(data []byte) (string, string) {
	var ip, mac string
	for len(data) >= 4 {
		size := int(binary.NativeEndian.Uint16(data[:2]))
		if size < 4 || (size+3)&^3 > len(data) {
			break
		}
		switch binary.NativeEndian.Uint16(data[2:4]) {
		case 1:
			switch size {
			case 8:
				ip = netip.AddrFrom4([4]byte(data[4:8])).String()
			case 20:
				ip = netip.AddrFrom16([16]byte(data[4:20])).String()
			}
		case 2:
			if size == 10 && data[4]&1 == 0 && !bytes.Equal(data[4:10], []byte{0, 0, 0, 0, 0, 0}) {
				mac = net.HardwareAddr(data[4:10]).String()
			}
		}
		data = data[(size+3)&^3:]
	}
	return ip, mac
}

func (m *monitor) readARPCache(now time.Time) {
	raw, err := os.ReadFile("/proc/net/arp")
	if err != nil || m.state.Iface == "" {
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[5] != m.state.Iface {
			continue
		}
		flags, _ := strconv.ParseUint(f[2], 0, 32)
		if flags&2 == 0 {
			continue
		}
		if hw, err := net.ParseMAC(f[3]); err == nil && len(hw) == 6 && hw[0]&1 == 0 {
			if _, known := m.hosts[hw.String()]; !known {
				m.observe(now, f[0], hw.String(), false)
			}
		}
	}
}

func loadNames() map[string]string {
	names := make(map[string]string)
	raw, err := os.ReadFile("/etc/hosts")
	if err != nil {
		return names
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(f) >= 2 {
			names[f[0]] = f[1]
		}
	}
	return names
}

func loadVendors() map[string]string {
	for _, path := range []string{"/usr/share/ieee-data/oui.txt", "/usr/share/hwdata/oui.txt", "/usr/share/wireshark/manuf"} {
		file, err := os.Open(path)
		if err == nil {
			vendors := scanVendors(file)
			file.Close()
			if len(vendors) > 0 {
				return vendors
			}
		}
	}
	return nil
}

func scanVendors(file io.Reader) map[string]string {
	result := make(map[string]string)
	scan := bufio.NewScanner(io.LimitReader(file, 32<<20))
	for scan.Scan() {
		line := scan.Text()
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		prefix := strings.ToUpper(strings.NewReplacer("-", "", ":", "").Replace(f[0]))
		if len(prefix) != 6 {
			continue
		}
		name := f[1]
		if f[1] == "(hex)" {
			name = strings.TrimSpace(strings.SplitN(line, "(hex)", 2)[1])
		} else if len(f) > 2 {
			name = strings.Join(f[2:], " ")
		}
		result[prefix] = name
	}
	return result
}

func (m *monitor) record(now time.Time, kind, message string) {
	m.state.Events = append(m.state.Events, event{now, kind, message})
	if len(m.state.Events) > 128 {
		m.state.Events = append([]event(nil), m.state.Events[len(m.state.Events)-128:]...)
	}
	m.dirty = true
}

func (m *monitor) observe(now time.Time, ip, mac string, local bool) {
	d, seen := m.hosts[mac]
	if !seen {
		if len(m.hosts) >= 1024 && !m.evictDevice() {
			return
		}
		d = device{MAC: mac, FirstSeen: now, Vendor: m.vendors[strings.ToUpper(strings.ReplaceAll(mac[:8], ":", ""))]}
		if !local {
			m.record(now, "NEW HOST", ip+" · "+mac)
		}
	} else if !d.Online {
		m.record(now, "HOST ONLINE", ip+" · "+mac)
	}
	if seen && d.IP != ip {
		m.record(now, "IP CHANGED", d.IP+" → "+ip+" · "+mac)
	}
	m.deviceConflict(now, d, ip)
	d.IP, d.LastSeen, d.Online = ip, now, true
	if local {
		d.Hostname, _ = os.Hostname()
	} else if name := m.names[ip]; name != "" {
		d.Hostname = name
	}
	m.hosts[mac], m.dirty = d, true
}

func (m *monitor) deviceConflict(now time.Time, current device, ip string) {
	if current.IP == ip && current.Online {
		return
	}
	for _, d := range m.hosts {
		if d.MAC != current.MAC && d.IP == ip && d.Online {
			m.record(now, "MAC CHANGED", ip+" · "+d.MAC+" → "+current.MAC)
			return
		}
	}
}

func (m *monitor) evictDevice() bool {
	var oldest device
	for _, d := range m.hosts {
		if !d.Online && (oldest.MAC == "" || d.LastSeen.Before(oldest.LastSeen)) {
			oldest = d
		}
	}
	if oldest.MAC == "" {
		return false
	}
	delete(m.hosts, oldest.MAC)
	return true
}

func (m *monitor) sweep(now time.Time) {
	for mac, d := range m.hosts {
		if d.Online && now.Sub(d.LastSeen) > 10*time.Minute {
			d.Online = false
			m.hosts[mac] = d
			m.record(now, "HOST OFFLINE", d.IP+" · "+mac)
		}
	}
}

const trafficSamples = 120

func (m *monitor) updateTraffic(now time.Time) {
	var values [2]uint64
	if m.state.Iface == "" {
		m.state.RX, m.state.TX = 0, 0
		return
	}
	for i, field := range []string{"rx_bytes", "tx_bytes"} {
		raw, err := os.ReadFile(filepath.Join("/sys/class/net", m.state.Iface, "statistics", field))
		if err != nil {
			m.lastTraffic = time.Time{}
			m.state.RX, m.state.TX = 0, 0
			return
		}
		values[i], _ = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	}
	m.sampleTraffic(now, values)
}

func (m *monitor) sampleTraffic(now time.Time, values [2]uint64) {
	last, previous := m.lastTraffic, m.bytes
	m.lastTraffic, m.bytes = now, values
	if last.IsZero() || !now.After(last) {
		return
	}
	if values[0] < previous[0] || values[1] < previous[1] {
		m.state.RX, m.state.TX = 0, 0
		m.state.TrafficSamples = nil
		return
	}
	elapsed := now.Sub(last).Seconds()
	rates := [2]uint64{uint64(float64(values[0]-previous[0]) / elapsed), uint64(float64(values[1]-previous[1]) / elapsed)}
	m.state.RX, m.state.TX = rates[0], rates[1]
	if len(m.state.TrafficSamples) == trafficSamples {
		copy(m.state.TrafficSamples, m.state.TrafficSamples[1:])
		m.state.TrafficSamples[trafficSamples-1] = rates
	} else {
		m.state.TrafficSamples = append(m.state.TrafficSamples, rates)
	}
}

func replaceFile(path string, mode os.FileMode, write func(io.Writer) error) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".netwatch-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = write(file)
	if err == nil {
		err = file.Chmod(mode)
	}
	return finishFile(file, path, err)
}

func finishFile(file *os.File, path string, err error) error {
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(file.Name(), path)
}

func publishJSON(path string, mode os.FileMode, value any) error {
	return replaceFile(path, mode, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(value)
	})
}

func (m *monitor) devicePath() string {
	return filepath.Join(filepath.Dir(m.config.history), "devices.json")
}

func (m *monitor) loadDevices() {
	var saved struct {
		Devices []device
		Events  []event
	}
	file, err := os.Open(m.devicePath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(os.Stderr, err)
		}
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 8<<20))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	if err = json.Unmarshal(raw, &saved); err != nil {
		err = json.Unmarshal(raw, &saved.Devices)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Unable to load previous devices:", err)
		return
	}
	for _, d := range saved.Devices {
		hw, err := net.ParseMAC(d.MAC)
		if err == nil && len(hw) == 6 {
			d.MAC, d.Online = hw.String(), false
			m.hosts[d.MAC] = d
		}
	}
	m.state.Events = saved.Events
}

func (m *monitor) writeState(now time.Time) error {
	m.state.Updated = now
	m.state.Devices = m.state.Devices[:0]
	for _, d := range m.hosts {
		m.state.Devices = append(m.state.Devices, d)
	}
	sort.Slice(m.state.Devices, func(i, j int) bool {
		a, b := m.state.Devices[i], m.state.Devices[j]
		return a.IP < b.IP || a.IP == b.IP && a.MAC < b.MAC
	})
	// /run is transient. Closing before rename is enough for its readers.
	return replaceRuntime(m.config.state, m.state)
}

func replaceRuntime(path string, state live) error {
	return replaceRuntimeValue(path, 0644, state)
}

func replaceRuntimeValue(path string, mode os.FileMode, state any) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(state)
	if err == nil {
		err = file.Chmod(mode)
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(file.Name(), path)
}

func (m *monitor) saveDevices(now time.Time) error {
	snapshot := struct {
		Devices []device `json:"devices"`
		Events  []event  `json:"events"`
	}{m.state.Devices, m.state.Events}
	if err := publishJSON(m.devicePath(), 0o644, snapshot); err != nil {
		return err
	}
	m.lastSave, m.dirty = now, false
	return nil
}

func (m *monitor) appendHistory(point sample) error {
	now := time.Unix(point.T, 0)
	day := now.UTC().Format("2006-01-02")
	if day != m.historyDay {
		if err := m.trimHistory(now); err != nil {
			return err
		}
		m.historyDay = day
	}
	file, err := os.OpenFile(m.config.history, os.O_APPEND|os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	err = appendSample(file, point)
	return errors.Join(err, file.Close())
}

func appendSample(file *os.File, point sample) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() > 0 {
		var tail [1]byte
		if _, err := file.ReadAt(tail[:], info.Size()-1); err != nil {
			return err
		}
		if tail[0] != '\n' {
			if _, err := file.WriteString("\n"); err != nil {
				return err
			}
		}
	}
	if err := json.NewEncoder(file).Encode(point); err != nil {
		return err
	}
	return file.Sync()
}

func (m *monitor) trimHistory(now time.Time) error {
	history, err := readHistory(m.config.history, now.Add(-25*time.Hour).Unix())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return replaceFile(m.config.history, 0o644, func(w io.Writer) error {
		encoder := json.NewEncoder(w)
		for _, point := range history {
			if err := encoder.Encode(point); err != nil {
				return err
			}
		}
		return nil
	})
}

func (m *monitor) acceptProbe(result probeResult) error {
	before := app{live: m.state, options: options{latency: 80, loss: 2, jitter: 25}}
	oldLabel, _ := before.health()
	m.state.GW, m.state.V4, m.state.V6 = result.gateway, result.v4, result.v6
	m.state.Probed, m.probing = true, false
	m.lastProbe = result.updated
	before.live = m.state
	label, _ := before.health()
	if oldLabel != label {
		m.record(result.updated, "LINK "+label, "Internet connectivity")
	}
	point := sample{T: result.updated.Unix(), A: result.v4.Avg, AL: historyLoss(result.v4),
		B: result.v6.Avg, BL: historyLoss(result.v6)}
	if label == "OFFLINE" {
		point.Outage = internetDown
	}
	return m.appendHistory(point)
}

func historyLoss(p probe) float64 {
	if p.NA {
		return -1
	}
	return p.Loss
}

func acquireLock(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("unable to lock %s: %w", path, err)
	}
	return file, nil
}

func heartbeatPath(state string) string {
	return state + ".sock"
}

func heartbeat(state string) {
	sendActivity(state, []byte{1})
}

func sendActivity(state string, packet []byte) {
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: heartbeatPath(state), Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	_, _ = conn.Write(packet)
}

func listenHeartbeat(state string) (<-chan clientActivity, func(), error) {
	path := heartbeatPath(state)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("not a socket: %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, nil, err
		}
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return nil, nil, err
	}
	closeSocket := func() { conn.Close(); os.Remove(path) }
	if err := os.Chmod(path, 0o666); err != nil {
		closeSocket()
		return nil, nil, err
	}
	activity := make(chan clientActivity, 8)
	go waitForActivity(conn, activity)
	return activity, closeSocket, nil
}

func waitForActivity(conn *net.UnixConn, activity chan<- clientActivity) {
	var packet [10]byte
	for {
		n, err := conn.Read(packet[:])
		if err != nil {
			return
		}
		message, ok := parseActivity(packet[:n])
		if ok {
			select {
			case activity <- message:
			default:
			}
		}
	}
}

func lookupPublic(ctx context.Context, family int) publicIP {
	host := "v4.ipinfo.io"
	if family == 6 {
		host = "v6.ipinfo.io"
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, fmt.Sprintf("tcp%d", family), address)
	}
	client := http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/json", nil)
	if err != nil {
		return publicIP{}
	}
	resp, err := client.Do(req)
	if err != nil {
		return publicIP{}
	}
	defer resp.Body.Close()
	var result publicIP
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&result) != nil {
		return publicIP{}
	}
	address, err := netip.ParseAddr(result.IP)
	if err != nil || address.Is6() != (family == 6) {
		return publicIP{}
	}
	return result
}

func collectPublic(ctx context.Context, have6 bool) [2]publicIP {
	result := make(chan publicIP, 1)
	go func() { result <- lookupPublic(ctx, 4) }()
	var ipv6 publicIP
	if have6 {
		ipv6 = lookupPublic(ctx, 6)
	}
	return [2]publicIP{<-result, ipv6}
}

func runDaemon(cfg monitorConfig) error {
	if filepath.Clean(cfg.state) == filepath.Clean(cfg.history) {
		return errors.New("state and history require different paths")
	}
	for _, path := range []string{cfg.state, cfg.history} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		lock, err := acquireLock(path + ".lock")
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	activity, closeSocket, err := listenHeartbeat(cfg.state)
	if err != nil {
		return err
	}
	defer closeSocket()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	m := &monitor{config: cfg, hosts: make(map[string]device), arpFD: -1,
		names: loadNames(), vendors: loadVendors()}
	m.state.DaemonVersion, m.state.GeoEnabled = version, cfg.geo
	m.state.IdleInterval = cfg.idle
	m.capture = startCapture(cfg.noFlows)
	if m.capture != nil {
		defer m.capture.file.Close()
		m.state.FlowCapture = true
	}
	m.state.TrafficInterval = cfg.trafficInterval.String()
	m.loadDevices()
	defer func() {
		if m.arpFD >= 0 {
			syscall.Close(m.arpFD)
		}
	}()
	return m.monitorLoop(ctx, activity)
}

func (m *monitor) monitorLoop(ctx context.Context, activity <-chan clientActivity) error {
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	trafficTimer := time.NewTicker(m.config.trafficInterval)
	defer trafficTimer.Stop()
	sampling := cfgSampling(m.config.trafficInterval)
	results := make(chan probeResult, 1)
	locations := make(chan [2]publicIP, 1)
	started := time.Now()
	v4, v6 := m.updateRoute(started)
	m.readNeighbors(started)
	m.updateTraffic(started)
	m.refreshLink(started, v4, v6)
	if err := m.writeState(time.Now()); err != nil {
		return err
	}
	m.startChecks(ctx, v4, v6, time.Now(), results, locations)
	lastRoute := started
	for {
		select {
		case <-ctx.Done():
			return m.shutdown()
		case <-trafficTimer.C:
			m.updateTraffic(time.Now())
		case message := <-activity:
			m.lastActivity = time.Now()
			if message.set {
				sampling.request(message.interval, m.lastActivity)
				m.setSampling(trafficTimer, &sampling, m.lastActivity)
			}
		case result := <-results:
			if result.routeVersion != m.routeVersion {
				m.probing = false
				continue
			}
			if err := m.acceptProbe(result); err != nil {
				fmt.Fprintln(os.Stderr, "Unable to write history:", err)
			}
			if err := m.writeState(time.Now()); err != nil {
				return err
			}
		case public := <-locations:
			m.state.Public4, m.state.Public6, m.geoBusy, m.state.GeoChecked = public[0], public[1], false, true
		case now := <-timer.C:
			m.setSampling(trafficTimer, &sampling, now)
			if now.Sub(lastRoute) >= 10*time.Second {
				v4, v6 = m.updateRoute(now)
				m.readNeighbors(now)
				m.sweep(now)
				lastRoute = now
			}
			if err := m.tick(ctx, v4, v6, now, results, locations); err != nil {
				return err
			}
		}
	}
}

func (m *monitor) tick(ctx context.Context, v4, v6 route, now time.Time, results chan<- probeResult, locations chan<- [2]publicIP) error {
	m.drainARP(now)
	m.refreshLink(now, v4, v6)
	m.publishFlows(now)
	if err := m.writeState(now); err != nil {
		return err
	}
	if m.dirty && now.Sub(m.lastSave) >= 30*time.Second {
		if err := m.saveDevices(now); err != nil {
			m.lastSave = now
			fmt.Fprintln(os.Stderr, "Unable to save device history:", err)
		}
	}
	m.startChecks(ctx, v4, v6, now, results, locations)
	return nil
}

func routeHasCarrier(path route) bool {
	if path.iface == "" {
		return false
	}
	dir := filepath.Join("/sys/class/net", path.iface)
	raw, err := os.ReadFile(filepath.Join(dir, "carrier"))
	if err == nil {
		return strings.TrimSpace(string(raw)) != "0"
	}
	// Some virtual interfaces do not report carrier.
	_, err = os.Stat(dir)
	return err == nil
}

func (m *monitor) refreshLink(now time.Time, v4, v6 route) {
	down := !routeHasCarrier(v4) && !routeHasCarrier(v6)
	if down != m.state.LinkDown {
		m.state.LinkDown = down
		m.routeVersion++
		m.lastProbe = time.Time{}
		m.state.Probed = false
		if down {
			m.record(now, "LINK OFFLINE", "No active route or carrier")
		} else {
			m.record(now, "LINK UP", "Route available; checking Internet")
		}
	}
	if down {
		m.state.Probed = true
		p := probe{NA: true, Reason: "No active route or carrier"}
		m.state.GW, m.state.V4, m.state.V6 = p, p, p
	}
}

func (m *monitor) startChecks(ctx context.Context, v4, v6 route, now time.Time, results chan<- probeResult, locations chan<- [2]publicIP) {
	interval := m.config.idle
	if now.Sub(m.lastActivity) <= 15*time.Second {
		interval = m.config.fast
	}
	if m.state.LinkDown {
		if now.Sub(m.lastProbe) >= interval {
			m.lastProbe = now
			point := sample{T: now.Unix(), AL: -1, BL: -1, Outage: linkDown}
			if err := m.appendHistory(point); err != nil {
				fmt.Fprintln(os.Stderr, "Unable to write outage:", err)
			}
		}
		return
	}
	if !m.probing && now.Sub(m.lastProbe) >= interval {
		m.probing = true
		generation := m.routeVersion
		go func() {
			result := collectProbes(ctx, m.config, v4, v6)
			result.routeVersion = generation
			results <- result
		}()
	}
	if m.config.geo && !m.geoBusy && now.Sub(m.lastGeo) >= 30*time.Minute {
		m.lastGeo, m.geoBusy = now, true
		go func() { locations <- collectPublic(ctx, v6.iface != "") }()
	}
}

func (m *monitor) shutdown() error {
	now := time.Now()
	m.state.Probed = false
	stateErr := m.writeState(time.Time{})
	if m.dirty {
		return errors.Join(stateErr, m.saveDevices(now))
	}
	return stateErr
}

func statusText(a *app) string {
	switch health, _ := a.health(); health {
	case "OFFLINE":
		return "[NET] DOWN"
	case "WAITING":
		return "[NET] WAIT"
	case "UNAVAILABLE":
		return "[NET] UNAVAILABLE"
	}
	p := a.live.V4
	if !p.OK {
		p = a.v6()
	}
	msg := "[NET] " + milliseconds(p.Avg)
	if p.Method == "TCP" {
		msg += " TCP"
	}
	loss := p.Loss
	if a.live.V4.OK && a.v6().OK {
		loss = max(a.live.V4.Loss, a.v6().Loss)
	}
	if loss > a.loss {
		msg += fmt.Sprintf("  %.1f%% LOSS", loss)
	}
	return msg + "  ↓" + compactRate(a.live.RX) + " ↑" + compactRate(a.live.TX)
}

func compactRate(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1fG", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0fK", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d", n)
	}
}

func panelLine(a *app) string {
	status, color := a.health()
	body := statusText(a)
	switch a.panelFormat {
	case "plain":
		return body
	case "waybar":
		value := struct {
			Text    string `json:"text"`
			Class   string `json:"class"`
			Tooltip string `json:"tooltip"`
		}{body, strings.ToLower(status), a.tooltip()}
		raw, _ := json.Marshal(value)
		return string(raw)
	case "polybar":
		return "%{F" + color + "}" + body + "%{F-}"
	default:
		var b strings.Builder
		style(&b, color, 38)
		return b.String() + body + "\x1b[0m"
	}
}

func (a *app) tooltip() string {
	if a.stateNotice != "" {
		return a.stateNotice
	}
	var rows []string
	for i, p := range []probe{a.live.GW, a.live.V4, a.v6()} {
		name, _ := a.level(p)
		label := []string{"Gateway", "IPv4", "IPv6"}[i]
		description := label + " " + name
		if name == "ONLINE" || name == "DEGRADED" {
			description += fmt.Sprintf("  %.1f ms · %.1f%% loss · %.1f ms jitter", p.Avg, p.Loss, p.Jitter)
			if p.Method != "" {
				description += " · " + p.Method
			}
		} else if name == "N/A" || name == "DOWN" {
			description += " · " + probeDetail(p, "No reply")
		}
		rows = append(rows, description)
	}
	return strings.Join(rows, "\n")
}

func runPanel(opt options) error {
	switch opt.panelFormat {
	case "ansi", "plain", "waybar", "polybar":
	default:
		return fmt.Errorf("unknown panel format %q", opt.panelFormat)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	a := app{options: opt}
	var lastBeat time.Time
	for {
		a.now = time.Now()
		a.loadLive()
		a.notifyEvents()
		if a.now.Sub(lastBeat) >= 5*time.Second {
			heartbeat(opt.state)
			lastBeat = a.now
		}
		if _, err := fmt.Println(panelLine(&a)); err != nil {
			if errors.Is(err, syscall.EPIPE) {
				return nil
			}
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func checkDaemon(opt options) error {
	a := app{options: opt, now: time.Now()}
	a.loadLive()
	if a.stateNotice != "" {
		return errors.New(a.stateNotice)
	}
	heartbeat(opt.state)
	if !a.live.Probed {
		return errors.New("Daemon is live · waiting for the first probe")
	}
	fmt.Println(statusText(&a))
	fmt.Printf("Daemon %s · updated %s ago · interface %s\n", optional(a.live.DaemonVersion, "legacy"), age(a.now, a.live.Updated), present(a.live.Iface))
	fmt.Println(a.tooltip())
	return nil
}

func (a *app) discoveryMode() string {
	if a.stateNotice != "" {
		return ""
	}
	if a.live.ARP {
		return "Passive ARP + kernel neighbor cache"
	}
	return "Kernel neighbor cache"
}

func (a *app) notifyEvents() {
	if !a.notify || a.stateNotice != "" {
		return
	}
	if a.lastAlert.IsZero() {
		a.lastAlert = a.live.Updated
		return
	}
	var message []string
	for _, event := range a.live.Events {
		if !event.Time.After(a.lastAlert) || event.Time.After(a.now) {
			continue
		}
		switch event.Kind {
		case "NEW HOST", "MAC CHANGED", "LINK OFFLINE", "LINK ONLINE", "LINK DEGRADED":
			message = append(message, event.Kind+" · "+strings.Map(clean, event.Text))
		}
	}
	a.lastAlert = a.live.Updated
	if len(message) > 0 {
		go notifyDesktop(message[:min(5, len(message))])
	}
}

func notifyDesktop(messages []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "notify-send", "--app-name=netwatch", "--", "netwatch", strings.Join(messages, "\n")).Run()
}

type clientActivity struct {
	set      bool
	interval time.Duration
}

type trafficSampling struct {
	base, current, override time.Duration
	expires                 time.Time
}

func cfgSampling(base time.Duration) trafficSampling {
	return trafficSampling{base: base, current: base}
}

func (s *trafficSampling) request(interval time.Duration, now time.Time) {
	s.override, s.expires = interval, now.Add(15*time.Second)
}

func (m *monitor) setSampling(timer *time.Ticker, sampling *trafficSampling, now time.Time) {
	next := sampling.base
	if sampling.override > 0 && now.Before(sampling.expires) {
		next = sampling.override
	}
	if next != sampling.current {
		sampling.current = next
		m.state.TrafficInterval = next.String()
		m.state.TrafficSamples = nil
		m.lastTraffic = time.Time{}
		m.updateTraffic(now)
		timer.Reset(next)
	}
}

func requestInterval(state string, interval time.Duration) {
	var packet [9]byte
	packet[0] = 2
	binary.BigEndian.PutUint64(packet[1:], uint64(interval))
	sendActivity(state, packet[:])
}

func parseActivity(packet []byte) (clientActivity, bool) {
	if len(packet) == 1 && packet[0] == 1 {
		return clientActivity{}, true
	}
	if len(packet) != 9 || packet[0] != 2 {
		return clientActivity{}, false
	}
	d := time.Duration(binary.BigEndian.Uint64(packet[1:]))
	if d != 0 && (d < 250*time.Millisecond || d > time.Minute) {
		return clientActivity{}, false
	}
	return clientActivity{true, d}, true
}

type preferences struct {
	Interval time.Duration   `json:"sample_interval_ns,omitempty"`
	Hidden   map[string]bool `json:"hidden_widgets,omitempty"`
}

var sampleIntervals = []time.Duration{
	250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 5 * time.Second,
	10 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute,
}

var widgets = []struct{ key, name string }{
	{"status", "Network quality and outages"}, {"connection", "Connection table"}, {"traffic", "Traffic and device count"},
	{"ipv4", "IPv4 latency"}, {"ipv6", "IPv6 latency"}, {"events", "Latest event"},
}

func (a *app) loadPreferences() {
	if a.demo || a.aliasPath == "" {
		return
	}
	a.settingsPath = filepath.Join(filepath.Dir(a.aliasPath), "preferences.json")
	a.prefs, _ = readPreferences(a.settingsPath)
}

func readPreferences(path string) (preferences, error) {
	var prefs preferences
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return prefs, nil
	}
	if err != nil {
		return prefs, err
	}
	defer file.Close()
	err = json.NewDecoder(io.LimitReader(file, 64<<10)).Decode(&prefs)
	if prefs.Interval != 0 && (prefs.Interval < 250*time.Millisecond || prefs.Interval > time.Minute) {
		prefs.Interval = 0
	}
	return prefs, err
}

func (a *app) savePreference(update func(*preferences)) {
	if a.settingsPath == "" {
		update(&a.prefs)
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.settingsPath), 0700); err != nil {
		a.notice = "Could not save preferences: " + err.Error()
		return
	}
	lock, err := acquireLock(a.settingsPath + ".lock")
	if err != nil {
		a.notice = "Could not lock preferences: " + err.Error()
		return
	}
	defer lock.Close()
	prefs, err := readPreferences(a.settingsPath)
	if err == nil {
		update(&prefs)
		err = publishJSON(a.settingsPath, 0600, prefs)
	}
	if err != nil {
		a.notice = "Could not save preferences: " + err.Error()
		return
	}
	a.prefs = prefs
}

func (a *app) toggleWidget(widget string) {
	a.savePreference(func(prefs *preferences) {
		if prefs.Hidden == nil {
			prefs.Hidden = make(map[string]bool)
		}
		if prefs.Hidden[widget] {
			delete(prefs.Hidden, widget)
		} else {
			prefs.Hidden[widget] = true
		}
	})
}

func (a *app) changeInterval(key string) {
	current := a.prefs.Interval
	if current == 0 {
		current, _ = time.ParseDuration(a.live.TrafficInterval)
	}
	if current == 0 {
		current = time.Second
	}
	var next time.Duration
	switch key {
	case "0":
		next = 0
	case "-":
		next = sampleIntervals[len(sampleIntervals)-1]
		for _, d := range sampleIntervals {
			if d > current {
				next = d
				break
			}
		}
	default:
		next = sampleIntervals[0]
		for i := len(sampleIntervals) - 1; i >= 0; i-- {
			if sampleIntervals[i] < current {
				next = sampleIntervals[i]
				break
			}
		}
	}
	a.savePreference(func(prefs *preferences) { prefs.Interval = next })
	if a.prefs.Interval != next {
		return
	}
	if a.demo {
		value := next
		if value == 0 {
			value = time.Second
		}
		a.live.TrafficInterval = value.String()
	} else {
		requestInterval(a.state, next)
	}
	if next == 0 {
		a.notice = "Requested daemon default"
	} else {
		a.notice = "Requested " + next.String()
	}
}

func (a *app) overlayKey(key string) {
	switch key {
	case "\x1b", "\t", "w":
		a.overlay = ""
	case "\x1b[A":
		a.overlayScroll = max(0, a.overlayScroll-1)
	case "\x1b[B":
		a.overlayScroll++
	case " ", "\r", "\n":
		if a.overlay == "widgets" && a.overlayScroll < len(widgets) {
			a.toggleWidget(widgets[a.overlayScroll].key)
		}
	}
}

func (a *app) overlayRows(width, height int) []line {
	if a.overlay == "widgets" {
		a.overlayScroll = min(a.overlayScroll, len(widgets)-1)
		visible := height - 2
		start := max(0, min(a.overlayScroll-visible+1, len(widgets)-visible))
		var rows []line
		for i := start; i < min(start+visible, len(widgets)); i++ {
			w := widgets[i]
			label := "[x] "
			if a.prefs.Hidden[w.key] {
				label = "[ ] "
			}
			cursor := "    "
			color := subtle
			if i == a.overlayScroll {
				cursor, color = "  › ", accent
			}
			rows = append(rows, line{tint(cursor+label+w.name, color)})
		}
		return frame(width, "Dashboard widgets · saved per user", rows)
	}
	help := []string{
		"Tab / Shift+Tab · next / previous tab",
		"1–8 / click · open a tab; q · exit; ? / F1 · help",
		"Overview: w · widgets, Space · toggle selected",
		"Overview: v · toggle IPv6, V · toggle IPv4",
		"Devices: ↑/↓ · select, e · rename, Enter · save",
		"Traffic: + faster, - slower, 0 · use daemon default",
		"History: ←/→ or 1–4 · change time range",
		"Network / LAN / Events: ↑/↓ · browse",
		"Flows: ↑/↓ · select, Enter · endpoints",
		"Flow detail: ←/→ · source/destination, Esc · back",
		"Flow detail: r · reverse DNS, g · IP country (ipinfo.io)",
		"Dashboard counts observed outages over the last 24h.",
		"Red at zero on latency graphs means no successful probe.",
		"netwatch check · latest measurements and daemon version",
		"netwatch daemon --help · configure collection and probes",
		"netwatch --panel --format waybar · status JSON stream",
		"netwatch --panel --format polybar · Polybar text stream",
	}
	visible := height - 2
	a.overlayScroll = min(a.overlayScroll, max(0, len(help)-visible))
	var rows []line
	for _, text := range help[a.overlayScroll:min(len(help), a.overlayScroll+visible)] {
		rows = append(rows, notes(text))
	}
	return frame(width, "Help · controls and commands", rows)
}

func sampleHealth(point sample) int {
	if point.Outage != "" {
		return -1
	}
	if point.AL >= 0 && point.AL < 100 || point.BL >= 0 && point.BL < 100 {
		return 1
	}
	if point.AL >= 100 || point.BL >= 100 {
		return -1
	}
	return 0
}

func outageTotals(history []sample, now time.Time, maxGap time.Duration, currentlyDown bool) (int, time.Duration) {
	start := now.Add(-24 * time.Hour).Unix()
	end := now.Unix()
	gap := int64(maxGap / time.Second)
	var count int
	var total int64
	var since, last int64
	active := false
	finish := func(until int64) {
		if active && until >= start {
			count++
			total += max(0, min(until, end)-max(start, since))
		}
		active = false
	}
	for _, s := range history {
		if s.T > end {
			break
		}
		if active && s.T-last > gap {
			finish(last)
		}
		switch sampleHealth(s) {
		case -1:
			if !active {
				since, active = s.T, true
			}
			last = s.T
		case 1:
			finish(s.T)
		}
	}
	if active {
		if currentlyDown && end-last <= gap {
			finish(end)
		} else {
			finish(last)
		}
	}
	return count, time.Duration(total) * time.Second
}

func (a *app) statusWidget(width int) []line {
	health, color := a.health()
	loss := line{bold("  "+health+"   ", color)}
	for i, p := range []probe{a.live.V4, a.v6()} {
		name := []string{"IPv4", "IPv6"}[i]
		if a.prefs.Hidden[strings.ToLower(name)] {
			continue
		}
		value := "N/A"
		if a.stateNotice == "" && a.live.Probed && !p.NA {
			value = fmt.Sprintf("%.1f%%", p.Loss)
		}
		loss = append(loss, tint(name+" loss "+value+"   ", subtle))
	}
	gap := a.live.IdleInterval
	if gap == 0 {
		gap = 5 * time.Minute
	}
	count, duration := outageTotals(a.history, a.now, gap+30*time.Second, a.stateNotice == "" && health == "OFFLINE")
	summary := fmt.Sprintf("24h observed · %d outages · %s down", count, duration)
	if a.historyNote != "" {
		summary = "24h outage history unavailable"
	}
	return frame(width, "Network quality", []line{loss, notes(summary)})
}

type lanLink struct {
	Name     string
	Index    int
	Loopback bool
	Prefixes []netip.Prefix
	Tunnel   bool
}

type flowKey struct {
	Source, Destination netip.AddrPort
	Protocol            uint8
	Interface           int
	Direction           uint8
}

type flow struct {
	flowKey
	Bytes, Rate uint64
	Last        time.Time
}

type flowSnapshot struct {
	Updated              time.Time
	Flows                []flow
	Omitted, KernelDrops uint64
}

const (
	outgoing uint8 = 1
	incoming uint8 = 2
	maxFlows       = 2048
)

type packetCapture struct {
	file      *os.File
	raw       syscall.RawConn
	done      chan struct{}
	drops     uint64
	mu        sync.Mutex
	flows     map[flowKey]flow
	published map[flowKey]uint64
	last      time.Time
	omitted   uint64
}

func startCapture(disabled bool) *packetCapture {
	if disabled {
		return nil
	}
	// The packet socket receives headers on local interfaces without promiscuous mode.
	const ethPAll = 3
	var protocol uint16
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&protocol))[:], ethPAll)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		return nil
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	file := os.NewFile(uintptr(fd), "netwatch-flows")
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		return nil
	}
	c := &packetCapture{file: file, raw: raw, done: make(chan struct{}), flows: make(map[flowKey]flow), published: make(map[flowKey]uint64)}
	go c.collect(raw, fd)
	return c
}

func (c *packetCapture) collect(raw syscall.RawConn, fd int) {
	defer close(c.done)
	var header [128]byte
	for {
		var n int
		var sa syscall.Sockaddr
		var receiveErr error
		err := raw.Read(func(_ uintptr) bool {
			for {
				n, sa, receiveErr = syscall.Recvfrom(fd, header[:], syscall.MSG_TRUNC)
				if !errors.Is(receiveErr, syscall.EINTR) {
					return !errors.Is(receiveErr, syscall.EAGAIN)
				}
			}
		})
		if err != nil || receiveErr != nil {
			return
		}
		link, ok := sa.(*syscall.SockaddrLinklayer)
		if !ok || link.Pkttype == syscall.PACKET_OTHERHOST || n <= 0 {
			continue
		}
		etherType := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&link.Protocol))[:])
		key, ok := decodeFlow(header[:min(n, len(header))], etherType)
		if !ok {
			continue
		}
		key.Interface, key.Direction = link.Ifindex, incoming
		if link.Pkttype == syscall.PACKET_OUTGOING {
			key.Direction = outgoing
		}
		c.account(key, uint64(n), time.Now())
	}
}

func (c *packetCapture) account(key flowKey, size uint64, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	value, exists := c.flows[key]
	if !exists {
		if len(c.flows) >= maxFlows {
			c.omitted++
			return
		}
		value.flowKey = key
	}
	value.Bytes += size
	value.Last = now
	c.flows[key] = value
}

func decodeFlow(header []byte, etherType uint16) (flowKey, bool) {
	for etherType == 0x8100 || etherType == 0x88a8 {
		if len(header) < 4 {
			return flowKey{}, false
		}
		etherType = binary.BigEndian.Uint16(header[2:4])
		header = header[4:]
	}
	var src, dst netip.Addr
	var proto byte
	var offset int
	first := true
	switch etherType {
	case 0x0800:
		if len(header) < 20 || header[0]>>4 != 4 {
			return flowKey{}, false
		}
		offset = int(header[0]&15) * 4
		if offset < 20 || offset > len(header) {
			return flowKey{}, false
		}
		src = netip.AddrFrom4([4]byte(header[12:16]))
		dst = netip.AddrFrom4([4]byte(header[16:20]))
		proto = header[9]
		first = binary.BigEndian.Uint16(header[6:8])&0x1fff == 0
	case 0x86dd:
		if len(header) < 40 || header[0]>>4 != 6 {
			return flowKey{}, false
		}
		src = netip.AddrFrom16([16]byte(header[8:24]))
		dst = netip.AddrFrom16([16]byte(header[24:40]))
		proto, offset, first = ipv6Transport(header)
	default:
		return flowKey{}, false
	}
	var a, b uint16
	if first && (proto == 6 || proto == 17 || proto == 132) && offset+4 <= len(header) {
		a = binary.BigEndian.Uint16(header[offset : offset+2])
		b = binary.BigEndian.Uint16(header[offset+2 : offset+4])
	}
	return flowKey{Source: netip.AddrPortFrom(src.Unmap(), a), Destination: netip.AddrPortFrom(dst.Unmap(), b), Protocol: proto}, true
}

func ipv6Transport(header []byte) (byte, int, bool) {
	next, offset := header[6], 40
	for range 8 {
		switch next {
		case 0, 43, 60, 44, 51:
		default:
			return next, offset, true
		}
		if offset+2 > len(header) {
			break
		}
		start := offset
		switch next {
		case 44:
			if offset+8 > len(header) {
				return next, offset, false
			}
			if binary.BigEndian.Uint16(header[offset+2:offset+4])&0xfff8 != 0 {
				return header[offset], offset + 8, false
			}
			offset += 8
		case 51:
			offset += (int(header[offset+1]) + 2) * 4
		default:
			offset += (int(header[offset+1]) + 1) * 8
		}
		next = header[start]
	}
	return next, offset, false
}

func (c *packetCapture) snapshot(now time.Time) flowSnapshot {
	if c.raw != nil {
		_ = c.raw.Control(func(fd uintptr) {
			var stats struct{ packets, drops uint32 }
			size := uint32(unsafe.Sizeof(stats))
			_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 263, 6,
				uintptr(unsafe.Pointer(&stats)), uintptr(unsafe.Pointer(&size)), 0)
			if errno == 0 {
				c.drops += uint64(stats.drops)
			}
		})
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := flowSnapshot{Updated: now, Omitted: c.omitted, KernelDrops: c.drops}
	seconds := now.Sub(c.last).Seconds()
	if c.last.IsZero() || seconds <= 0 {
		seconds = 1
	}
	c.last = now
	for key, value := range c.flows {
		if now.Sub(value.Last) > 60*time.Second {
			delete(c.flows, key)
			delete(c.published, key)
			continue
		}
		value.Rate = uint64(float64(value.Bytes-c.published[key]) / seconds)
		c.published[key] = value.Bytes
		out.Flows = append(out.Flows, value)
	}
	return out
}

func flowPath(state string) string { return state + ".flows.json" }

func (m *monitor) publishFlows(now time.Time) {
	if m.capture == nil {
		return
	}
	select {
	case <-m.capture.done:
		m.state.FlowCapture = false
		return
	default:
	}
	snapshot := m.capture.snapshot(now)
	if err := replaceRuntimeValue(flowPath(m.config.state), 0640, snapshot); err != nil {
		fmt.Fprintln(os.Stderr, "Unable to publish flows:", err)
	}
}

func readFlowSnapshot(path string, now time.Time) (flowSnapshot, error) {
	var data flowSnapshot
	file, err := os.Open(path)
	if err != nil {
		return data, err
	}
	defer file.Close()
	err = json.NewDecoder(io.LimitReader(file, 4<<20)).Decode(&data)
	if err == nil && now.Sub(data.Updated) > 12*time.Second {
		err = errors.New("flow snapshot is stale")
	}
	return data, err
}

func (a *app) refreshFlows() {
	if a.tab != 4 && a.tab != 6 {
		return
	}
	var selected flowKey
	if a.flowSelection >= 0 && a.flowSelection < len(a.flows) {
		selected = a.flows[a.flowSelection].flowKey
	}
	snapshot, err := readFlowSnapshot(flowPath(a.state), a.now)
	if err == nil && a.live.FlowCapture && a.stateNotice == "" {
		a.flows = snapshot.Flows
		a.flowInfo = "Observed IP headers · last 60s"
		if dropped := snapshot.Omitted + snapshot.KernelDrops; dropped > 0 {
			a.flowInfo += fmt.Sprintf(" · %d packets dropped since launch", dropped)
		}
	} else {
		a.flows = readSocketFlows()
		a.flowInfo = "Connected sockets · interface and rates unavailable"
		if errors.Is(err, os.ErrPermission) {
			a.flowInfo = "Socket view · join netwatch group for capture"
		}
	}
	sort.Slice(a.flows, func(i, j int) bool {
		x, y := a.flows[i], a.flows[j]
		if x.Rate != y.Rate {
			return x.Rate > y.Rate
		}
		if x.Bytes != y.Bytes {
			return x.Bytes > y.Bytes
		}
		if x.Source != y.Source {
			return x.Source.Compare(y.Source) < 0
		}
		if x.Destination != y.Destination {
			return x.Destination.Compare(y.Destination) < 0
		}
		if x.Protocol != y.Protocol {
			return x.Protocol < y.Protocol
		}
		if x.Interface != y.Interface {
			return x.Interface < y.Interface
		}
		return x.Direction < y.Direction
	})
	for i, f := range a.flows {
		if f.flowKey == selected {
			a.flowSelection = i
			break
		}
	}
}

func readSocketFlows() []flow {
	var flows []flow
	for i, kind := range []string{"tcp", "tcp6", "udp", "udp6"} {
		file, err := os.Open("/proc/net/" + kind)
		if err != nil {
			continue
		}
		s := bufio.NewScanner(io.LimitReader(file, 2<<20))
		for s.Scan() && len(flows) < maxFlows {
			f := strings.Fields(s.Text())
			if len(f) < 4 || f[3] == "0A" || f[3] == "06" {
				continue
			}
			src, dst := procEndpoint(f[1]), procEndpoint(f[2])
			if !src.IsValid() || !dst.IsValid() || dst.Addr().IsUnspecified() {
				continue
			}
			flows = append(flows, flow{flowKey: flowKey{Source: src, Destination: dst, Protocol: [2]uint8{6, 17}[i/2]}})
		}
		file.Close()
	}
	return flows
}

func procEndpoint(text string) netip.AddrPort {
	ip, port, ok := strings.Cut(text, ":")
	if !ok || len(ip) != 8 && len(ip) != 32 {
		return netip.AddrPort{}
	}
	raw, err := hex.DecodeString(ip)
	if err != nil {
		return netip.AddrPort{}
	}
	for i := 0; i < len(raw); i += 4 {
		v := binary.BigEndian.Uint32(raw[i : i+4])
		binary.NativeEndian.PutUint32(raw[i:i+4], v)
	}
	parsed, ok := netip.AddrFromSlice(raw)
	number, err := strconv.ParseUint(port, 16, 16)
	if !ok || err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(parsed.Unmap(), uint16(number))
}

func parseVPNPeers(text string) ([]netip.AddrPort, error) {
	var peers []netip.AddrPort
	if strings.TrimSpace(text) == "" {
		return peers, nil
	}
	for _, s := range strings.Split(text, ",") {
		addr, err := netip.ParseAddrPort(strings.TrimSpace(s))
		if err != nil || addr.Port() == 0 || addr.Addr().IsUnspecified() {
			return nil, fmt.Errorf("invalid VPN peer %q (expected IP:port)", s)
		}
		peers = appendPeer(peers, addr)
	}
	return peers, nil
}

func appendPeer(peers []netip.AddrPort, peer netip.AddrPort) []netip.AddrPort {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	for _, known := range peers {
		if known == peer {
			return peers
		}
	}
	return append(peers, peer)
}

func vpnLink(name string) bool {
	if tunnel(name) {
		return true
	}
	_, err := os.Stat(filepath.Join("/sys/class/net", name, "tun_flags"))
	return err == nil
}

func (m *monitor) updateTopology() {
	var links []lanLink
	var tunnels []string
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		link := lanLink{Name: iface.Name, Index: iface.Index, Tunnel: vpnLink(iface.Name), Loopback: iface.Flags&net.FlagLoopback != 0}
		if link.Tunnel {
			tunnels = append(tunnels, iface.Name)
		}
		addresses, _ := iface.Addrs()
		for _, addr := range addresses {
			prefix, err := netip.ParsePrefix(addr.String())
			if err == nil {
				link.Prefixes = append(link.Prefixes, prefix)
			}
		}
		links = append(links, link)
	}
	m.state.Links, m.state.VPNInterfaces = links, tunnels
	m.state.Neighbors = readLANNeighbors()
	if len(tunnels) > 0 {
		m.state.VPN = strings.Join(tunnels, ", ")
	}
	m.state.IPv4Path = routeForTargets(route{}, m.config.v4).iface
	m.state.IPv6Path = routeForTargets(route{}, m.config.v6).iface
	m.state.VPNPeers = append([]netip.AddrPort(nil), m.config.vpnPeers...)
	if len(tunnels) > 0 {
		m.state.VPNPeers = discoverWGPeers(m.state.VPNPeers)
	}
}

func discoverWGPeers(peers []netip.AddrPort) []netip.AddrPort {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "wg", "show", "all", "endpoints").Output()
	if err != nil {
		return peers
	}
	for _, row := range strings.Split(string(raw), "\n") {
		f := strings.Fields(row)
		if len(f) < 3 {
			continue
		}
		peer, err := netip.ParseAddrPort(f[len(f)-1])
		if err == nil {
			peers = appendPeer(peers, peer)
		}
	}
	return peers
}

func isPublicIP(addr netip.Addr) bool {
	return addr.IsValid() && addr.IsGlobalUnicast() && !addr.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(addr)
}

func (a *app) flowInterface(f flow) lanLink {
	for _, iface := range a.live.Links {
		if iface.Index == f.Interface && f.Interface > 0 {
			return iface
		}
	}
	if f.Interface <= 0 {
		return lanLink{}
	}
	if link, err := net.InterfaceByIndex(f.Interface); err == nil {
		return lanLink{Name: link.Name, Index: link.Index, Tunnel: vpnLink(link.Name), Loopback: link.Flags&net.FlagLoopback != 0}
	}
	return lanLink{Name: fmt.Sprintf("if#%d", f.Interface)}
}

func classifyFlow(f flow, link lanLink, activeVPN bool, peers []netip.AddrPort) string {
	switch {
	case f.Interface == 0:
		return "Socket"
	case link.Tunnel:
		return "Tunnel"
	case link.Loopback:
		return "Local"
	}
	remote := f.Destination
	if f.Direction == incoming {
		remote = f.Source
	}
	if activeVPN && (f.Protocol == 6 || f.Protocol == 17) {
		for _, peer := range peers {
			if peer == remote {
				return "VPN peer"
			}
		}
	}
	for _, prefix := range link.Prefixes {
		if prefix.Contains(remote.Addr()) {
			return "LAN"
		}
	}
	if !isPublicIP(remote.Addr()) {
		return "Local/private"
	}
	if f.Direction == outgoing && activeVPN {
		return "Possible bypass"
	}
	return "Direct IP"
}

func (a *app) flowCategory(f flow) string {
	return classifyFlow(f, a.flowInterface(f), a.live.VPN != "", a.live.VPNPeers)
}

func (a *app) vpnReport() []line {
	if a.live.VPN == "" {
		return []line{notes("No active VPN interface detected")}
	}
	rows := []line{
		notes("Active interface: " + a.live.VPN),
		notes("Probe routes: IPv4 " + present(a.live.IPv4Path) + " · IPv6 " + present(a.live.IPv6Path)),
	}
	for _, peer := range a.live.VPNPeers[:min(4, len(a.live.VPNPeers))] {
		rows = append(rows, notes("Peer → "+peer.String()))
	}
	if len(a.live.VPNPeers) == 0 {
		rows = append(rows, notes("Peer unknown · use daemon --vpn-peers IP:port"))
	}
	if a.stateNotice != "" || !strings.HasPrefix(a.flowInfo, "Observed IP") {
		return append(rows, notes("Bypass checks need interface capture"))
	}
	routes := make(map[netip.Addr]bool)
	for _, f := range a.flows {
		if a.flowCategory(f) == "Possible bypass" {
			routes[f.Destination.Addr()] = true
		}
	}
	if len(routes) == 0 {
		return append(rows, notes("No direct public egress observed in this window"))
	}
	return append(rows, line{tint(fmt.Sprintf("  Possible bypass: %d public destinations (see Flows)", len(routes)), yellow)})
}

func protocolName(p uint8) string {
	switch p {
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 1:
		return "ICMP"
	case 58:
		return "ICMPv6"
	case 132:
		return "SCTP"
	default:
		return fmt.Sprintf("IP/%d", p)
	}
}

func endpointText(value netip.AddrPort) string {
	if value.Port() == 0 {
		return value.Addr().String()
	}
	return value.String()
}

func (a *app) flowRows(width, height int) []line {
	if a.flowDetail != nil {
		return a.endpointRows(width, height)
	}
	title := fmt.Sprintf("Flows · %d directions", len(a.flows))
	rows := []line{notes(optional(a.flowInfo, "Waiting for flow data"))}
	if len(a.flows) == 0 {
		return frame(width, title, append(rows, notes("No flows reported")))
	}
	a.flowSelection = min(a.flowSelection, len(a.flows)-1)
	visible := height - 3
	start := max(0, min(a.flowSelection-visible+1, len(a.flows)-visible))
	for i := start; i < min(start+visible, len(a.flows)); i++ {
		f := a.flows[i]
		color, cursor := subtle, "    "
		if i == a.flowSelection {
			color, cursor = accent, "  › "
		}
		category := a.flowCategory(f)
		if category == "Possible bypass" {
			color = yellow
		}
		length := max(8, (width-30)/2)
		path := fit(endpointText(f.Source), length) + " → " + fit(endpointText(f.Destination), length)
		rhs := protocolName(f.Protocol) + " " + category
		if width >= 92 && f.Interface > 0 {
			rhs += " " + present(a.flowInterface(f).Name) + " " + rate(f.Rate)
		}
		y := 4 + len(rows)
		a.links = append(a.links, click{y, 2, width - 1, "flow:" + strconv.Itoa(i)})
		rows = append(rows, line{tint(cursor+path+"  "+rhs, color)})
	}
	return frame(width, title, rows)
}

func (a *app) flowKey(key string) bool {
	if a.flowDetail == nil {
		if strings.HasPrefix(key, "flow:") {
			a.flowSelection, _ = strconv.Atoi(strings.TrimPrefix(key, "flow:"))
			a.openFlow()
			return true
		}
		if key == "\r" || key == "\n" {
			a.openFlow()
			return true
		}
		return false
	}
	switch key {
	case "\x1b":
		a.flowDetail = nil
	case "\x1b[D":
		a.flowSide = false
	case "\x1b[C":
		a.flowSide = true
	case "r", "g":
		a.resolveEndpoint(key == "g")
	default:
		return false
	}
	return true
}

func (a *app) openFlow() {
	if a.flowSelection >= 0 && a.flowSelection < len(a.flows) {
		f := a.flows[a.flowSelection]
		a.flowDetail = &f
		a.flowSide = f.Direction != incoming
	}
}

func (a *app) selectedEndpoint() netip.AddrPort {
	if a.flowSide {
		return a.flowDetail.Destination
	}
	return a.flowDetail.Source
}

type endpointInfo struct {
	Address       netip.Addr
	Name, Country string
}

func (a *app) resolveEndpoint(country bool) {
	addr := a.selectedEndpoint().Addr()
	if a.demo || !addr.IsValid() {
		return
	}
	if a.resolving {
		a.notice = "Lookup already running"
		return
	}
	if country && !isPublicIP(addr) {
		a.notice = "Country unavailable for local IP"
		return
	}
	a.resolving = true
	previous := a.endpointDetails[addr]
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		previous.Address = addr
		if country {
			previous.Country = lookupCountry(ctx, addr)
		} else {
			names, _ := net.DefaultResolver.LookupAddr(ctx, addr.String())
			previous.Name = "No PTR record"
			if len(names) > 0 {
				previous.Name = strings.TrimSuffix(names[0], ".")
			}
		}
		a.resolve <- previous
	}()
}

func lookupCountry(ctx context.Context, addr netip.Addr) string {
	req, err := http.NewRequestWithContext(ctx, "GET", lookupURL(addr)+"/json", nil)
	if err != nil {
		return "Unavailable"
	}
	client := http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "Unavailable"
	}
	defer resp.Body.Close()
	var info publicIP
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&info) != nil {
		return "Unavailable"
	}
	return countryName(info.Country)
}

func countryName(code string) string {
	if code == "" {
		return "Unavailable"
	}
	raw, err := os.ReadFile("/usr/share/iso-codes/json/iso_3166-1.json")
	if err == nil {
		var list struct {
			Countries []struct {
				Code string `json:"alpha_2"`
				Name string
			} `json:"3166-1"`
		}
		if json.Unmarshal(raw, &list) == nil {
			for _, entry := range list.Countries {
				if entry.Code == code {
					return entry.Name + " (" + code + ")"
				}
			}
		}
	}
	return code
}

func lookupURL(addr netip.Addr) string {
	return "https://ipinfo.io/" + addr.String()
}

func (a *app) endpointRows(width, height int) []line {
	f := *a.flowDetail
	title := protocolName(f.Protocol) + " · " + a.flowCategory(f)
	side := "Source"
	if a.flowSide {
		side = "Destination"
	}
	end := a.selectedEndpoint()
	info := a.endpointDetails[end.Addr()]
	label := info.Name
	if label == "" {
		label = "r: look up"
	}
	country := info.Country
	if country == "" {
		country = "g: look up"
	}
	if !isPublicIP(end.Addr()) {
		country = "Local/private"
	}
	title = side + " · " + title
	prefix := []line{notes(endpointText(end)), notes("Name: " + label), notes("Country: " + country)}
	if isPublicIP(end.Addr()) {
		url := lookupURL(end.Addr())
		for url != "" {
			part := url[:min(len(url), width-6)]
			prefix = append(prefix, notes(part))
			url = url[len(part):]
		}
	}
	prefix = append(prefix, notes("From: "+endpointText(f.Source)), notes("To:   "+endpointText(f.Destination)))
	if f.Interface > 0 {
		prefix = append(prefix, notes("Via "+a.flowInterface(f).Name+" · "+rate(f.Rate)+" · "+fmt.Sprint(f.Bytes)+" bytes"))
	}
	if a.resolving && len(prefix) < height-2 {
		prefix = append(prefix, notes("Lookup in progress"))
	}
	return frame(width, title, prefix[:min(height-2, len(prefix))])
}

func (a *app) lanRows(width, height int) []line {
	var rows []line
	found := make(map[string]bool)
	for _, link := range a.live.Links {
		if link.Loopback || link.Tunnel {
			continue
		}
		var prefixes []string
		for _, p := range link.Prefixes {
			prefixes = append(prefixes, p.Masked().String())
		}
		rows = append(rows, line{bold("  "+link.Name+"  "+strings.Join(prefixes, " · "), accent)})
		for _, p := range link.Prefixes {
			rows = append(rows, notes("  ├─ Local "+p.Addr().String()))
			for _, address := range []string{a.live.Gateway, a.live.IPv6Gateway} {
				ip, err := netip.ParseAddr(address)
				if err == nil && p.Contains(ip.WithZone("")) && (address != a.live.Gateway || a.live.Iface == "" || a.live.Iface == link.Name) && (address != a.live.IPv6Gateway || a.live.IPv6Interface == "" || a.live.IPv6Interface == link.Name) {
					rows = append(rows, notes("  ├─ Gateway "+address))
				}
			}
		}
		for _, d := range a.live.Devices {
			ip, err := netip.ParseAddr(d.IP)
			if err != nil || d.IP == a.live.Gateway || d.IP == a.live.LocalIP || found[d.MAC] {
				continue
			}
			for _, p := range link.Prefixes {
				if p.Contains(ip) {
					state := "offline"
					if d.Online {
						state = "online"
					}
					rows = append(rows, notes("  ├─ "+d.IP+"  "+a.deviceName(d)+" · "+state))
					found[d.MAC] = true
					break
				}
			}
		}
		for _, entry := range a.live.Neighbors {
			if entry.Index != link.Index || !entry.Address.Is6() {
				continue
			}
			address := entry.Address.String()
			if address == a.live.IPv6Gateway || address+"%"+link.Name == a.live.IPv6Gateway {
				continue
			}
			name := entry.MAC
			for _, d := range a.live.Devices {
				if d.MAC == entry.MAC {
					name = a.deviceName(d)
					break
				}
			}
			rows = append(rows, notes("  ├─ "+address+"  "+name+" · IPv6 neighbor"))
		}
	}
	var unmatched []line
	for _, d := range a.live.Devices {
		if !found[d.MAC] && d.IP != a.live.Gateway && d.IP != a.live.LocalIP {
			unmatched = append(unmatched, notes("  ├─ "+d.IP+"  "+a.deviceName(d)))
		}
	}
	if len(unmatched) > 0 {
		rows = append(rows, heading("Devices without a current subnet"))
		rows = append(rows, unmatched...)
	}
	if len(rows) == 0 {
		rows = append(rows, notes("No LAN interface data yet"))
	}
	visible := height - 2
	a.lanScroll = min(a.lanScroll, max(0, len(rows)-visible))
	return frame(width, "LAN topology · local addresses and observed neighbors",
		rows[a.lanScroll:min(a.lanScroll+visible, len(rows))])
}

type lanNeighbor struct {
	Index   int
	Address netip.Addr
	MAC     string
}

func readLANNeighbors() []lanNeighbor {
	raw, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_INET6)
	if err != nil {
		return nil
	}
	messages, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil
	}
	var result []lanNeighbor
	for _, msg := range messages {
		data := msg.Data
		if msg.Header.Type != syscall.RTM_NEWNEIGH || len(data) < 12 || data[0] != syscall.AF_INET6 {
			continue
		}
		state := binary.NativeEndian.Uint16(data[8:10])
		if state&0xde == 0 {
			continue
		}
		ip, mac := neighborAttrs(data[12:])
		addr, err := netip.ParseAddr(ip)
		if err == nil && addr.Is6() && mac != "" {
			result = append(result, lanNeighbor{int(binary.NativeEndian.Uint32(data[4:8])), addr, mac})
			if len(result) >= 512 {
				break
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Index != result[j].Index {
			return result[i].Index < result[j].Index
		}
		return result[i].Address.Compare(result[j].Address) < 0
	})
	return result
}
