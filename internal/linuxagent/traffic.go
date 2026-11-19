package linuxagent

import (
	"context"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/traffic"
)

// Traffic takes one monitoring sample: the kernel's per-interface counters plus
// the per-rule counters of the CrossGuard table, with rates derived against the
// previous call.
//
// The two sources degrade independently. A host whose nft build has no JSON output
// (or that has not loaded a table yet) still gets the interface view; only the
// interface read is allowed to fail the call, because without it there is no
// sample at all.
func (n *NftPlane) Traffic(ctx context.Context) (platform.Traffic, error) {
	ifaces, err := traffic.ReadProcNetDev(n.procNetDev)
	if err != nil {
		return platform.Traffic{}, err
	}
	now := n.clock()
	cur := platform.Traffic{
		At:         now.UTC().Format(time.RFC3339Nano),
		Interfaces: ifaces,
	}

	// "-j" is the JSON export; parsing it means no output-format guessing. A
	// failure here is not fatal: the rule counters are an enrichment.
	if raw, rerr := n.run(ctx, n.nft, "-j", "list", "table", "inet", TableName); rerr == nil {
		if rules, perr := traffic.ParseNftCounters([]byte(raw)); perr == nil {
			cur.Rules = rules
		}
	}

	n.mu.Lock()
	prev, prevAt := n.lastTraffic, n.lastTrafficAt
	n.lastTraffic, n.lastTrafficAt = cur, now
	n.mu.Unlock()

	if prevAt.IsZero() {
		cur.Totals = traffic.Totals(cur)
		return cur, nil
	}
	return traffic.Derive(prev, cur, now.Sub(prevAt)), nil
}
