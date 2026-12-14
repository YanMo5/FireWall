// Package metrics turns the host's own counters into a sample an operator (and the
// management API) can read: interface byte/packet counters from /proc/net/dev and
// per-rule hit counters from the nftables ruleset.
//
// Nothing here shells out. The nftables read is handed in as raw JSON so the caller
// owns command execution (only internal/agent/linux may run commands), and the
// /proc read is a path so a test can point it at a fixture.
package metrics

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// ReadProcNetDev reads and parses a /proc/net/dev file.
func ReadProcNetDev(path string) ([]platform.InterfaceTraffic, error) {
	f, err := os.Open(path)
	if err != nil {
		// os.Open already names the path; wrapping it again produces
		// "open /x: open /x: ..." in the dashboard row.
		return nil, fmt.Errorf("traffic: %w", err)
	}
	defer func() { _ = f.Close() }()
	return ParseProcNetDev(f)
}

// ParseProcNetDev parses the kernel's per-interface counters.
//
// The format is two header lines followed by one line per interface:
//
//	eth0: 1234567 8901 0 0 0 0 0 0 7654321 2109 0 0 0 0 0 0
//	      |rx bytes|packets|errs|drop|fifo|frame|compressed|multicast
//	                       |tx bytes|packets|errs|drop|...
//
// A line that does not have at least the 16 standard fields is an error rather
// than "zero": silently reporting zeroes for an interface would look like a
// network that went idle.
func ParseProcNetDev(r io.Reader) ([]platform.InterfaceTraffic, error) {
	out := make([]platform.InterfaceTraffic, 0, 8)
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		if line <= 2 {
			continue // the two header lines
		}
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		name, rest, ok := strings.Cut(text, ":")
		if !ok {
			return nil, fmt.Errorf("traffic: %s: line %d has no interface name", "proc/net/dev", line)
		}
		fields := strings.Fields(rest)
		if len(fields) < 16 {
			return nil, fmt.Errorf("traffic: interface %q: %d counters, want at least 16", strings.TrimSpace(name), len(fields))
		}
		nums := make([]uint64, 16)
		for i := 0; i < 16; i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("traffic: interface %q: counter %d (%q): %w", strings.TrimSpace(name), i, fields[i], err)
			}
			nums[i] = v
		}
		out = append(out, platform.InterfaceTraffic{
			Name:      strings.TrimSpace(name),
			RxBytes:   nums[0],
			RxPackets: nums[1],
			RxErrors:  nums[2],
			RxDropped: nums[3],
			TxBytes:   nums[8],
			TxPackets: nums[9],
			TxErrors:  nums[10],
			TxDropped: nums[11],
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("traffic: read proc/net/dev: %w", err)
	}
	return out, nil
}

// ParseNftCounters extracts per-rule counters from "nft -j list table ..." output.
//
// The rule comment written by the renderer ("id=<id> prio=<n>") is the only stable
// key: nft handles change across reloads, the comment does not. A rule without a
// counter expression, or without a comment, is skipped - it cannot be attributed
// to a policy rule.
func ParseNftCounters(raw []byte) ([]platform.RuleTraffic, error) {
	var doc struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("traffic: nft json: %w", err)
	}
	out := make([]platform.RuleTraffic, 0, 16)
	for _, item := range doc.Nftables {
		var env struct {
			Rule *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(item, &env); err != nil || env.Rule == nil {
			continue
		}
		id := RuleIDFromComment(env.Rule.Comment)
		if id == "" {
			continue
		}
		action, packets, bytes, ok := scanExprs(env.Rule.Expr)
		if !ok {
			continue
		}
		out = append(out, platform.RuleTraffic{RuleID: id, Action: action, Packets: packets, Bytes: bytes})
	}
	return out, nil
}

// RuleIDFromComment returns the "id=" value of a rendered rule comment, or "".
func RuleIDFromComment(comment string) string {
	for _, field := range strings.Fields(comment) {
		if strings.HasPrefix(field, "id=") {
			return strings.TrimPrefix(field, "id=")
		}
	}
	return ""
}

// scanExprs finds the counter and the terminal verdict of one rule.
func scanExprs(exprs []json.RawMessage) (action string, packets, bytes uint64, ok bool) {
	for _, raw := range exprs {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			continue
		}
		if c, has := m["counter"]; has {
			var counter struct {
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			}
			if err := json.Unmarshal(c, &counter); err == nil {
				packets, bytes = counter.Packets, counter.Bytes
			}
			continue
		}
		for _, verdict := range []string{"accept", "drop", "reject"} {
			if _, has := m[verdict]; has {
				action = verdict
			}
		}
	}
	return action, packets, bytes, action != ""
}

// Derive fills the *PerSecond fields by diffing two cumulative samples, and
// recomputes the totals. A counter that went backwards (interface reset, ruleset
// reload) keeps its absolute value and reports a zero rate: a negative or absurd
// spike on a dashboard is worse than a gap.
func Derive(prev, cur platform.Traffic, window time.Duration) platform.Traffic {
	secs := window.Seconds()
	if secs <= 0 {
		cur.Totals = Totals(cur)
		return cur
	}

	prevIfaces := make(map[string]platform.InterfaceTraffic, len(prev.Interfaces))
	for _, p := range prev.Interfaces {
		prevIfaces[p.Name] = p
	}
	for i := range cur.Interfaces {
		c := &cur.Interfaces[i]
		p, ok := prevIfaces[c.Name]
		if !ok {
			continue
		}
		if c.RxBytes >= p.RxBytes {
			c.RxBytesPerSecond = float64(c.RxBytes-p.RxBytes) / secs
		}
		if c.TxBytes >= p.TxBytes {
			c.TxBytesPerSecond = float64(c.TxBytes-p.TxBytes) / secs
		}
		if c.RxPackets >= p.RxPackets {
			c.RxPacketsPerSecond = float64(c.RxPackets-p.RxPackets) / secs
		}
		if c.TxPackets >= p.TxPackets {
			c.TxPacketsPerSecond = float64(c.TxPackets-p.TxPackets) / secs
		}
	}

	prevRules := make(map[string]platform.RuleTraffic, len(prev.Rules))
	for _, p := range prev.Rules {
		prevRules[p.RuleID] = p
	}
	for i := range cur.Rules {
		c := &cur.Rules[i]
		p, ok := prevRules[c.RuleID]
		if !ok || c.Packets < p.Packets {
			continue
		}
		c.PacketsPerSecond = float64(c.Packets-p.Packets) / secs
	}
	for i := range cur.Rules {
		c := &cur.Rules[i]
		if p, ok := prevRules[c.RuleID]; ok && c.Bytes >= p.Bytes {
			c.BytesPerSecond = float64(c.Bytes-p.Bytes) / secs
		}
	}

	cur.Totals = Totals(cur)
	return cur
}

// Totals sums the interfaces and classifies the rule counters by verdict.
func Totals(t platform.Traffic) platform.TrafficTotals {
	var tot platform.TrafficTotals
	for _, i := range t.Interfaces {
		tot.RxBytes += i.RxBytes
		tot.TxBytes += i.TxBytes
		tot.RxPackets += i.RxPackets
		tot.TxPackets += i.TxPackets
		tot.RxBytesPerSecond += i.RxBytesPerSecond
		tot.TxBytesPerSecond += i.TxBytesPerSecond
		tot.RxPacketsPerSecond += i.RxPacketsPerSecond
		tot.TxPacketsPerSecond += i.TxPacketsPerSecond
	}
	for _, r := range t.Rules {
		switch r.Action {
		case "accept":
			tot.AllowedPackets += r.Packets
		case "drop", "reject":
			tot.DeniedPackets += r.Packets
		}
	}
	return tot
}
