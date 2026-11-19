package linuxagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const procFixture = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0:  5000000    4000    0    0    0     0          0         0  2000000    1500    0    0    0     0       0          0
`

const nftJSON = `{"nftables":[{"rule":{"family":"inet","table":"cg","chain":"input","comment":"id=allow-https prio=100","expr":[{"counter":{"packets":120,"bytes":9800}},{"accept":null}]}}]}`

// TestTrafficTakesASampleAndDerivesRates pins the two-source sample: interface
// counters always come from the kernel file, per-rule counters from nft, and the
// second call reports rates against the first.
func TestTrafficTakesASampleAndDerivesRates(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "dev")
	writeFixture := func(s string) {
		if err := os.WriteFile(proc, []byte(s), 0o600); err != nil {
			t.Fatalf("write proc fixture: %v", err)
		}
	}
	writeFixture(procFixture)

	var now time.Time
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "nft" && len(args) > 0 && args[0] == "-j" {
			return nftJSON, nil
		}
		return "", nil
	}}
	plane := newPlaneWith(t, r, func(o *Options) {
		o.ProcNetDev = proc
		o.Clock = func() time.Time { return now }
	})

	now = time.Unix(1700000000, 0).UTC()
	first, err := plane.Traffic(context.Background())
	if err != nil {
		t.Fatalf("first sample: %v", err)
	}
	if len(first.Interfaces) != 1 || first.Interfaces[0].Name != "eth0" || first.Interfaces[0].RxBytes != 5000000 {
		t.Fatalf("interfaces = %+v", first.Interfaces)
	}
	if len(first.Rules) != 1 || first.Rules[0].RuleID != "allow-https" || first.Rules[0].Packets != 120 {
		t.Fatalf("rules = %+v", first.Rules)
	}
	if first.Totals.RxBytes != 5000000 || first.Totals.AllowedPackets != 120 {
		t.Fatalf("totals = %+v", first.Totals)
	}
	// The first sample has nothing to diff against, so no rate is invented.
	if first.Interfaces[0].RxBytesPerSecond != 0 {
		t.Fatalf("first sample carries a rate: %+v", first.Interfaces[0])
	}

	// Two seconds later the interface has moved 2000 bytes and the rule 2 packets.
	writeFixture(strings.Replace(procFixture, "5000000", "5002000", 1))
	now = now.Add(2 * time.Second)
	second, err := plane.Traffic(context.Background())
	if err != nil {
		t.Fatalf("second sample: %v", err)
	}
	if got := second.Interfaces[0].RxBytesPerSecond; got != 1000 {
		t.Fatalf("rx rate = %v, want 1000", got)
	}
}

// TestTrafficSurvivesAnUnavailableRuleSource pins the degradation rule: a host
// whose nft cannot export JSON still gets the interface view.
func TestTrafficSurvivesAnUnavailableRuleSource(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "dev")
	if err := os.WriteFile(proc, []byte(procFixture), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		return "", os.ErrNotExist
	}}
	plane := newPlaneWith(t, r, func(o *Options) { o.ProcNetDev = proc })

	sample, err := plane.Traffic(context.Background())
	if err != nil {
		t.Fatalf("traffic: %v", err)
	}
	if len(sample.Interfaces) != 1 {
		t.Fatalf("interfaces = %+v", sample.Interfaces)
	}
	if len(sample.Rules) != 0 {
		t.Fatalf("rules = %+v, want none", sample.Rules)
	}
}

// TestTrafficFailsWhenTheHostCountersAreUnreadable pins that a missing counter
// source is an error, never an all-zero sample that looks like an idle host.
func TestTrafficFailsWhenTheHostCountersAreUnreadable(t *testing.T) {
	plane := newPlaneWith(t, &fakeRunner{}, func(o *Options) {
		o.ProcNetDev = filepath.Join(t.TempDir(), "absent")
	})
	if _, err := plane.Traffic(context.Background()); err == nil {
		t.Fatal("an unreadable /proc/net/dev must fail the sample")
	}
}
