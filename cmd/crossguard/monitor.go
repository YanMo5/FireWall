package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/crossguard/crossguard/internal/linuxagent"
	"github.com/crossguard/crossguard/internal/platform"
)

// monitorOptions is the validated form of the monitor flags.
type monitorOptions struct {
	procNetDev string
	interval   time.Duration
	count      int
	asJSON     bool
}

// runMonitor prints traffic samples: per-interface byte and packet rates, and the
// per-rule hit counters when the host's nft can report them.
//
// It is a read-only command by construction: the only thing it touches is
// /proc/net/dev and "nft -j list table inet cg". It can therefore run unprivileged
// on a host where the agent is already running, and it is safe to leave open.
func runMonitor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("monitor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts monitorOptions
	fs.StringVar(&opts.procNetDev, "proc", "/proc/net/dev", "per-interface counter source")
	fs.DurationVar(&opts.interval, "interval", 2*time.Second, "sampling interval")
	fs.IntVar(&opts.count, "count", 0, "number of samples to print (0 = until interrupted)")
	fs.BoolVar(&opts.asJSON, "json", false, "emit one JSON object per sample")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if opts.interval <= 0 {
		fmt.Fprintln(stderr, "crossguard monitor: -interval must be positive")
		return exitUsage
	}
	if opts.count < 0 {
		fmt.Fprintln(stderr, "crossguard monitor: -count must not be negative")
		return exitUsage
	}

	plane, err := linuxagent.NewNftPlane(linuxagent.Options{
		Runner:     linuxagent.ExecRunner{},
		ProcNetDev: opts.procNetDev,
	})
	if err != nil {
		fmt.Fprintf(stderr, "crossguard monitor: %v\n", err)
		return exitFailure
	}

	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	printed := 0
	for {
		sample, err := plane.Traffic(context.Background())
		if err != nil {
			fmt.Fprintf(stderr, "crossguard monitor: %v\n", err)
			return exitFailure
		}
		if opts.asJSON {
			if err := enc.Encode(sample); err != nil {
				fmt.Fprintf(stderr, "crossguard monitor: write: %v\n", err)
				return exitFailure
			}
		} else {
			writeMonitorTable(stdout, sample)
		}
		printed++
		if opts.count > 0 && printed >= opts.count {
			break
		}
		time.Sleep(opts.interval)
	}
	return exitOK
}

// writeMonitorTable renders one sample. The columns are stable so the output can
// be watched with watch(1) or diffed between runs.
func writeMonitorTable(w io.Writer, t platform.Traffic) {
	fmt.Fprintf(w, "# %s  rx=%s  tx=%s\n", t.At,
		humanBytes(t.Totals.RxBytesPerSecond), humanBytes(t.Totals.TxBytesPerSecond))

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "INTERFACE\tRX/s\tTX/s\tRX PKTS/s\tTX PKTS/s\tRX DROP\tTX DROP")
	for _, i := range t.Interfaces {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%.1f\t%.1f\t%d\t%d\n",
			i.Name, humanBytes(i.RxBytesPerSecond), humanBytes(i.TxBytesPerSecond),
			i.RxPacketsPerSecond, i.TxPacketsPerSecond, i.RxDropped, i.TxDropped)
	}
	fmt.Fprintf(tw, "TOTAL\t%s\t%s\t%.1f\t%.1f\t\t\n",
		humanBytes(t.Totals.RxBytesPerSecond), humanBytes(t.Totals.TxBytesPerSecond),
		t.Totals.RxPacketsPerSecond, t.Totals.TxPacketsPerSecond)
	_ = tw.Flush()

	if len(t.Rules) == 0 {
		return
	}
	sort.Slice(t.Rules, func(i, j int) bool { return t.Rules[i].Packets > t.Rules[j].Packets })
	top := 5
	if len(t.Rules) < top {
		top = len(t.Rules)
	}
	fmt.Fprintf(w, "RULES (top %d by packets, allowed=%d denied=%d)\n", top,
		t.Totals.AllowedPackets, t.Totals.DeniedPackets)
	rt := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(rt, "RULE\tACTION\tPACKETS\tBYTES\tPKTS/s")
	for _, r := range t.Rules[:top] {
		fmt.Fprintf(rt, "%s\t%s\t%d\t%s\t%.1f\n", r.RuleID, r.Action, r.Packets, humanBytes(float64(r.Bytes)), r.PacketsPerSecond)
	}
	_ = rt.Flush()
}

// humanBytes renders a byte count or rate with a binary unit. Below one byte per
// second the value is shown as 0 B/s rather than a fraction of a byte.
func humanBytes(v float64) string {
	const unit = 1024.0
	if v < unit {
		return fmt.Sprintf("%.0f B/s", v)
	}
	units := []string{"KiB/s", "MiB/s", "GiB/s", "TiB/s"}
	value := v
	for _, u := range units {
		value /= unit
		if value < unit {
			return fmt.Sprintf("%.1f %s", value, u)
		}
	}
	return fmt.Sprintf("%.1f PiB/s", value/unit)
}
