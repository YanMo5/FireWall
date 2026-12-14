package linux

import "testing"

func TestParseJournalLine(t *testing.T) {
	line := "CG policy=campus-health-host version=3 rule=svc-ssh action=accept IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.4 PROTO=TCP SPT=54321 DPT=22"
	ev, ok := ParseJournalLine("agt_local", line)
	if !ok {
		t.Fatal("valid nft journal line was rejected")
	}
	if ev.Policy != "campus-health-host" || ev.Version != 3 || ev.RuleID != "svc-ssh" {
		t.Fatalf("prefix fields = %+v", ev)
	}
	if ev.Action != "accept" {
		t.Fatalf("action = %q, want accept", ev.Action)
	}
	if ev.Src != "203.0.113.9" || ev.Dst != "10.0.0.4" || ev.Dport != 22 || ev.Direction != "inbound" {
		t.Fatalf("packet fields = %+v", ev)
	}
	if _, ok := ParseJournalLine("agt_local", "unrelated kernel message"); ok {
		t.Fatal("unrelated kernel line was accepted")
	}
}
