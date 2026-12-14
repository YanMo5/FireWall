package metrics

import (
	"strings"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

const procFixture = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:     1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0
  eth0:  5000000    4000    2    3    0     0          0         0  2000000    1500    1    4    0     0       0          0
`

func TestParseProcNetDev(t *testing.T) {
	ifaces, err := ParseProcNetDev(strings.NewReader(procFixture))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ifaces) != 2 {
		t.Fatalf("interfaces = %d, want 2", len(ifaces))
	}
	eth := ifaces[1]
	if eth.Name != "eth0" || eth.RxBytes != 5000000 || eth.RxPackets != 4000 || eth.RxDropped != 3 {
		t.Fatalf("rx counters = %+v", eth)
	}
	if eth.TxBytes != 2000000 || eth.TxPackets != 1500 || eth.TxErrors != 1 || eth.TxDropped != 4 {
		t.Fatalf("tx counters = %+v", eth)
	}
}

// TestParseProcNetDevRejectsShortLines pins that a malformed line is an error, not
// a zero: a fabricated "idle interface" is worse than a visible read failure.
func TestParseProcNetDevRejectsShortLines(t *testing.T) {
	bad := "h1\nh2\neth0: 1 2 3\n"
	if _, err := ParseProcNetDev(strings.NewReader(bad)); err == nil {
		t.Fatal("a line with 3 counters must be rejected")
	}
}

// nftFixture is real "nft -j list table inet cg" output, trimmed to the elements
// this parser reads: a table, two commented rules with counters, and the marker
// rule (which has no comment and must be skipped).
const nftFixture = `{"nftables":[
	{"metainfo":{"version":"1.0.6"}},
	{"table":{"family":"inet","name":"cg"}},
	{"rule":{"family":"inet","table":"cg","chain":"input","comment":"id=allow-https prio=100",
	 "expr":[{"match":{}},{"counter":{"packets":120,"bytes":9800}},{"accept":null}]}},
	{"rule":{"family":"inet","table":"cg","chain":"input","comment":"id=deny-all prio=200",
	 "expr":[{"counter":{"packets":30,"bytes":1800}},{"drop":null}]}},
	{"rule":{"family":"inet","table":"cg","chain":"cgmeta","expr":[{"return":null}]}}
]}`

func TestParseNftCounters(t *testing.T) {
	rules, err := ParseNftCounters([]byte(nftFixture))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("rules = %+v, want the two commented rules", rules)
	}
	if rules[0].RuleID != "allow-https" || rules[0].Action != "accept" || rules[0].Packets != 120 || rules[0].Bytes != 9800 {
		t.Fatalf("allow rule = %+v", rules[0])
	}
	if rules[1].RuleID != "deny-all" || rules[1].Action != "drop" || rules[1].Packets != 30 {
		t.Fatalf("deny rule = %+v", rules[1])
	}
}

func TestRuleIDFromComment(t *testing.T) {
	cases := map[string]string{
		"id=allow-https prio=100": "allow-https",
		"prio=100 id=deny-all":    "deny-all",
		"":                        "",
		"cg:fingerprint=sha256:x": "",
	}
	for comment, want := range cases {
		if got := RuleIDFromComment(comment); got != want {
			t.Fatalf("RuleIDFromComment(%q) = %q, want %q", comment, got, want)
		}
	}
}

func TestDeriveRatesAndReset(t *testing.T) {
	prev := platform.Traffic{
		Interfaces: []platform.InterfaceTraffic{{Name: "eth0", RxBytes: 5000000, TxBytes: 2000000, RxPackets: 4000, TxPackets: 1500}},
		Rules:      []platform.RuleTraffic{{RuleID: "allow-https", Action: "accept", Packets: 120, Bytes: 9800}},
	}
	cur := platform.Traffic{
		Interfaces: []platform.InterfaceTraffic{{Name: "eth0", RxBytes: 5002000, TxBytes: 2001000, RxPackets: 4004, TxPackets: 1502}},
		Rules:      []platform.RuleTraffic{{RuleID: "allow-https", Action: "accept", Packets: 124, Bytes: 10000}},
	}
	got := Derive(prev, cur, 2*time.Second)
	if got.Interfaces[0].RxBytesPerSecond != 1000 {
		t.Fatalf("rx rate = %v, want 1000", got.Interfaces[0].RxBytesPerSecond)
	}
	if got.Interfaces[0].RxPacketsPerSecond != 2 {
		t.Fatalf("rx packet rate = %v, want 2", got.Interfaces[0].RxPacketsPerSecond)
	}
	if got.Rules[0].PacketsPerSecond != 2 || got.Rules[0].BytesPerSecond != 100 {
		t.Fatalf("rule rate = %+v", got.Rules[0])
	}
	if got.Totals.AllowedPackets != 124 {
		t.Fatalf("totals = %+v", got.Totals)
	}

	// A counter that went backwards (interface reset, ruleset reload) must not
	// produce a negative or absurd rate.
	reset := platform.Traffic{Interfaces: []platform.InterfaceTraffic{{Name: "eth0", RxBytes: 10}}}
	got = Derive(prev, reset, 2*time.Second)
	if got.Interfaces[0].RxBytesPerSecond != 0 {
		t.Fatalf("reset rate = %v, want 0", got.Interfaces[0].RxBytesPerSecond)
	}
}

func TestTotalsClassifiesVerdicts(t *testing.T) {
	tot := Totals(platform.Traffic{
		Interfaces: []platform.InterfaceTraffic{{Name: "eth0", RxBytes: 10, TxBytes: 20}},
		Rules: []platform.RuleTraffic{
			{RuleID: "a", Action: "accept", Packets: 5},
			{RuleID: "b", Action: "drop", Packets: 3},
			{RuleID: "c", Action: "reject", Packets: 2},
		},
	})
	if tot.RxBytes != 10 || tot.TxBytes != 20 || tot.AllowedPackets != 5 || tot.DeniedPackets != 5 {
		t.Fatalf("totals = %+v", tot)
	}
}
