package windows

import (
	"strings"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

func windowsPolicy() platform.CompiledPolicy {
	return platform.CompiledPolicy{
		PolicyName: "server-web", Version: 1, Platform: platform.TargetWindows, Default: platform.ActionDeny,
		Rules: []platform.CompiledRule{
			{ID: "allow-ssh", Direction: "inbound", Action: "allow", Protocol: "tcp",
				Source: "10.0.0.0/8", Destination: "0.0.0.0/0", PortMin: 22, PortMax: 22, Weight: 1_000_000},
			{ID: "allow-dns", Direction: "outbound", Action: "allow", Protocol: "udp",
				Source: "0.0.0.0/0", Destination: "192.0.2.0/24", PortMin: 53, PortMax: 53, Weight: 999_999},
		},
	}
}

func filterByRule(t *testing.T, fs []wfpFilter, rule string) wfpFilter {
	t.Helper()
	for _, f := range fs {
		if f.RuleID == rule {
			return f
		}
	}
	t.Fatalf("no filter for rule %q", rule)
	return wfpFilter{}
}

func conditionByField(t *testing.T, f wfpFilter, field wfpGUID) wfpCondition {
	t.Helper()
	for _, c := range f.Conditions {
		if c.Field == field {
			return c
		}
	}
	t.Fatalf("filter %q has no condition for field %x", f.RuleID, field[:2])
	return wfpCondition{}
}

func TestBuildWFPFiltersMapsDirectionsAndDefault(t *testing.T) {
	fs, err := buildWFPFilters(windowsPolicy())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(fs) != 6 {
		t.Fatalf("filters = %d, want 2 v4 catch-all + 2 v6 block + 2 rules", len(fs))
	}

	for _, f := range fs {
		if f.RuleID == "default" {
			if f.Action != fwpActionBlock || f.Weight != 0 || len(f.Conditions) != 0 {
				t.Fatalf("default filter = %+v", f)
			}
		}
		if f.RuleID == "ipv6-unmodelled" {
			if f.Action != fwpActionBlock {
				t.Fatalf("IPv6 must be blocked, got %+v", f)
			}
			if f.Layer != layerALEConnectV6 && f.Layer != layerALERecvV6 {
				t.Fatalf("IPv6 filter on wrong layer %x", f.Layer[:2])
			}
		}
	}

	ssh := filterByRule(t, fs, "allow-ssh")
	if ssh.Layer != layerALERecvV4 || ssh.Action != fwpActionPermit || ssh.Weight != 1_000_000 {
		t.Fatalf("inbound filter = %+v", ssh)
	}
	if got := conditionByField(t, ssh, condIPProtocol); got.Lo != 6 || got.Type != fwpTypeUint8 {
		t.Fatalf("protocol condition = %+v", got)
	}
	if got := conditionByField(t, ssh, condIPRemoteAddr); got.Lo != 0x0000000A || got.Hi != 0xFFFFFF0A || got.Match != fwpMatchRange {
		t.Fatalf("remote address range = %+v", got)
	}
	if got := conditionByField(t, ssh, condIPLocalPort); got.Lo != 0x1600 || got.Match != fwpMatchEqual {
		t.Fatalf("inbound port must be the local port in network order: %+v", got)
	}

	dns := filterByRule(t, fs, "allow-dns")
	if dns.Layer != layerALEConnectV4 || dns.Weight != 999_999 {
		t.Fatalf("outbound filter = %+v", dns)
	}
	if got := conditionByField(t, dns, condIPRemoteAddr); got.Lo != 0x000200C0 || got.Hi != 0xFF0200C0 {
		t.Fatalf("remote range = %+v", got)
	}
	if got := conditionByField(t, dns, condIPRemotePort); got.Lo != 0x3500 {
		t.Fatalf("outbound port must be the remote port in network order: %+v", got)
	}
}

func TestBuildWFPFiltersDefaultAllowAndBoth(t *testing.T) {
	p := windowsPolicy()
	p.Default = platform.ActionAllow
	p.Rules = []platform.CompiledRule{{
		ID: "deny-both", Direction: "both", Action: "deny", Protocol: "any",
		Source: "0.0.0.0/0", Destination: "0.0.0.0/0", PortAny: true, Weight: 10,
	}}
	fs, err := buildWFPFilters(p)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	both := 0
	for _, f := range fs {
		if f.RuleID == "deny-both" {
			both++
			if f.Action != fwpActionBlock {
				t.Fatalf("deny action = %+v", f)
			}
		}
		if f.RuleID == "default" && f.Action != fwpActionPermit {
			t.Fatalf("default allow catch-all = %+v", f)
		}
	}
	if both != 2 {
		t.Fatalf("both rule produced %d filters, want 2", both)
	}
}

func TestBuildWFPFiltersRefusesUnweightedRules(t *testing.T) {
	p := windowsPolicy()
	p.Rules[0].Weight = 0
	if _, err := buildWFPFilters(p); err == nil || !strings.Contains(err.Error(), "weight") {
		t.Fatalf("expected a weight refusal, got %v", err)
	}
}

func TestWFPStateRoundTrip(t *testing.T) {
	s := wfpState{
		Version: 1, Policy: "server-web", PolicyVersion: 3, Default: "deny",
		Rules:     windowsPolicy().Rules,
		FilterIDs: []uint64{10, 11, 12},
		At:        time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC),
	}
	raw, err := encodeState(s)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeState(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Policy != s.Policy || got.PolicyVersion != 3 || len(got.FilterIDs) != 3 || len(got.Rules) != 2 {
		t.Fatalf("round-trip = %+v", got)
	}
	clone := got.clone()
	clone.FilterIDs[0] = 99
	if got.FilterIDs[0] != 10 {
		t.Fatal("clone aliases the filter ID slice")
	}
}
