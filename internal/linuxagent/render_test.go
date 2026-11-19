package linuxagent

import (
	"strings"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

func samplePolicy() policy.Policy {
	return policy.Policy{
		APIVersion: policy.APIVersionV1,
		Kind:       policy.KindPolicy,
		Metadata:   policy.Metadata{Name: "edge-web", Version: 3},
		Spec: policy.Spec{
			DefaultAction: policy.ActionDeny,
			Rules: []policy.Rule{
				{ID: "allow-https", Priority: 100, Direction: policy.DirectionInbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoTCP, Source: "any", Destination: "any", Port: "443", Log: true},
				{ID: "allow-dns", Priority: 200, Direction: policy.DirectionOutbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoUDP, Source: "any", Destination: "any", Port: "53"},
				{ID: "allow-ntp", Priority: 300, Direction: policy.DirectionBoth, Action: policy.ActionAllow,
					Protocol: policy.ProtoUDP, Source: "any", Destination: "any", Port: "123"},
			},
		},
	}
}

func compiledLinux(t *testing.T) platform.CompiledPolicy {
	t.Helper()
	cp, err := compiler.Compile(platform.TargetLinux, samplePolicy())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return cp
}

func TestRenderRefusesUnsafeInput(t *testing.T) {
	cp := compiledLinux(t)
	cp.SemanticFingerprint = ""
	if _, err := Render(cp); err == nil {
		t.Fatal("an unfingerprinted policy must not be rendered")
	}

	cp = compiledLinux(t)
	cp.Default = "reject"
	if _, err := Render(cp); err == nil {
		t.Fatal("an unknown default action must not be rendered")
	}
}

// TestRenderNeverFlushesWholeRuleset is the single most important renderer
// assertion: `flush ruleset` would delete unrelated host rules and could leave an
// allow-everything state behind if a later statement failed.
func TestRenderNeverFlushesWholeRuleset(t *testing.T) {
	script, err := Render(compiledLinux(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(script, "flush ruleset") {
		t.Fatal("the rendered script must never flush the whole ruleset")
	}
	if !strings.Contains(script, "destroy table inet "+TableName) {
		t.Fatalf("the script must only destroy its own table:\n%s", script)
	}
	for _, foreign := range []string{"table ip ", "table inet filter", "iptables"} {
		if strings.Contains(script, foreign) {
			t.Fatalf("the script touches a foreign object %q:\n%s", foreign, script)
		}
	}
}

func TestRenderStructure(t *testing.T) {
	script, err := Render(compiledLinux(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for _, want := range []string{
		"table inet " + TableName,
		"cg:policy=edge-web cg:version=3 " + FingerprintMarker + "=sha256:",
		"type filter hook input priority 0; policy drop;",
		"type filter hook output priority 0; policy drop;",
		"type filter hook forward priority 0; policy drop;",
		"ct state established,related accept",
		"meta nfproto ipv6 drop",
		"chain " + MarkerChain,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("rendered script missing %q:\n%s", want, script)
		}
	}
	if !strings.Contains(script, "dport 443") {
		t.Errorf("https rule not rendered:\n%s", script)
	}
	if !strings.Contains(script, "dport 53") {
		t.Errorf("dns rule not rendered:\n%s", script)
	}
	if !strings.Contains(script, "log prefix") {
		t.Errorf("logging annotation not rendered:\n%s", script)
	}
	if !strings.Contains(script, `comment "id=allow-https prio=100"`) {
		t.Errorf("rule comment not rendered:\n%s", script)
	}
}

func TestRenderPlacesRulesInMatchingChains(t *testing.T) {
	script, err := Render(compiledLinux(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	input := chainBody(t, script, "input")
	output := chainBody(t, script, "output")

	if !strings.Contains(input, "dport 443") {
		t.Error("inbound rule must be in the input chain")
	}
	if strings.Contains(input, "dport 53") {
		t.Error("outbound-only rule must not leak into the input chain")
	}
	if !strings.Contains(output, "dport 53") {
		t.Error("outbound rule must be in the output chain")
	}
	if !strings.Contains(input, "dport 123") || !strings.Contains(output, "dport 123") {
		t.Error("a both-direction rule must be rendered in both chains")
	}
}

func chainBody(t *testing.T, script, name string) string {
	t.Helper()
	start := strings.Index(script, "\tchain "+name+" {")
	if start < 0 {
		t.Fatalf("chain %s not found", name)
	}
	rest := script[start:]
	end := strings.Index(rest, "\n\t}\n")
	if end < 0 {
		t.Fatalf("chain %s is not terminated", name)
	}
	return rest[:end]
}

func TestRenderIsDeterministic(t *testing.T) {
	a, err := Render(compiledLinux(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	b, err := Render(compiledLinux(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if a != b {
		t.Fatal("rendering the same compiled policy twice produced different output")
	}
}

func TestParseFingerprint(t *testing.T) {
	cp := compiledLinux(t)
	script, err := Render(cp)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	// The candidate file carries the marker in its header, so the file itself can
	// be audited without asking the kernel.
	got, err := ParseFingerprint(script)
	if err != nil {
		t.Fatalf("ParseFingerprint(candidate): %v", err)
	}
	if got != cp.SemanticFingerprint {
		t.Fatalf("parsed %q, want %q", got, cp.SemanticFingerprint)
	}

	// On a live host the marker is a rule comment, which `nft list ruleset`
	// prints quoted, as part of the rule. This is the form CheckDrift actually
	// sees, and the form a file-comment parser would miss.
	listing := "table inet " + TableName + " {\n" +
		"\tchain " + MarkerChain + " {\n" +
		"\t\treturn comment \"" + FingerprintMarker + "=" + cp.SemanticFingerprint + "\"\n" +
		"\t}\n}\n"
	got, err = ParseFingerprint(listing)
	if err != nil {
		t.Fatalf("ParseFingerprint(listing): %v", err)
	}
	if got != cp.SemanticFingerprint {
		t.Fatalf("parsed %q from a live listing, want %q", got, cp.SemanticFingerprint)
	}

	if _, err := ParseFingerprint("table inet other { }"); err == nil {
		t.Fatal("a ruleset without the marker must be reported as unmanaged")
	}
}

// TestFingerprintMarkerIsPersistedAsRuleComment is the anti-regression test for
// the drift-detection hole found in review: the marker used to exist only as a
// `#` comment in the candidate file, and `nft list ruleset` never prints those,
// so CheckDrift could not work on a real host while the fake runner hid it.
func TestFingerprintMarkerIsPersistedAsRuleComment(t *testing.T) {
	cp := compiledLinux(t)
	script, err := Render(cp)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	body := chainBody(t, script, MarkerChain)

	want := `comment "` + FingerprintMarker + "=" + cp.SemanticFingerprint + `"`
	if !strings.Contains(body, want) {
		t.Fatalf("marker chain must carry a rule comment %s so `nft list ruleset` keeps it:\n%s", want, body)
	}
	for _, hooked := range []string{"hook", "type filter", "policy "} {
		if strings.Contains(body, hooked) {
			t.Fatalf("marker chain must be inert (no %q), it carries data only:\n%s", hooked, body)
		}
	}
	// Nothing may jump to or goto the marker chain: it must never be traversed,
	// otherwise the marker rule would sit in the packet path.
	for _, edge := range []string{"jump " + MarkerChain, "goto " + MarkerChain} {
		if strings.Contains(script, edge) {
			t.Fatalf("marker chain must never be traversed, found %q:\n%s", edge, script)
		}
	}
}

func TestFormatOnActive(t *testing.T) {
	cases := map[string]string{
		"5m0s":   "5min",
		"90s":    "90s",
		"1500ms": "1500ms",
	}
	for in, want := range cases {
		d, err := time.ParseDuration(in)
		if err != nil {
			t.Fatalf("parse %s: %v", in, err)
		}
		if got := formatOnActive(d); got != want {
			t.Fatalf("formatOnActive(%s) = %q, want %q", in, got, want)
		}
	}
}

// TestRenderDoesNotSpecialCaseLoopback pins the removal of the implicit
// "iif lo accept": it used to sit before every rule, so a deny on 127.0.0.1 was
// silently void while the semantic models could not see the exception at all.
func TestRenderDoesNotSpecialCaseLoopback(t *testing.T) {
	script, err := Render(compiledLinux(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(script, "\"lo\" accept") {
		t.Fatalf("loopback must not be accepted implicitly:\n%s", script)
	}
	for _, chain := range []string{"input", "output"} {
		body := chainBody(t, script, chain)
		if strings.Contains(body, "\"lo\"") {
			t.Fatalf("%s chain still special-cases the loopback interface:\n%s", chain, body)
		}
	}
}

// TestRenderPinsIPv4AndDropsIPv6 pins the address-family contract: the policy
// language cannot express IPv6, so no rule may match it and the chain must drop
// it explicitly instead of leaving it to the default action.
func TestRenderPinsIPv4AndDropsIPv6(t *testing.T) {
	cp := compiledLinux(t)
	script, err := Render(cp)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(script, "meta nfproto ipv6 drop") {
		t.Fatalf("IPv6 must be dropped explicitly:\n%s", script)
	}
	if got, want := strings.Count(script, "meta nfproto ipv4"), len(cp.Rules); got < want {
		t.Fatalf("only %d of %d rules are pinned to IPv4:\n%s", got, want, script)
	}
	for _, chain := range []string{"input", "output"} {
		body := chainBody(t, script, chain)
		v6 := strings.Index(body, "meta nfproto ipv6 drop")
		v4 := strings.Index(body, "meta nfproto ipv4")
		if v6 < 0 || v4 < 0 || v6 > v4 {
			t.Fatalf("%s chain must drop IPv6 before any IPv4 rule:\n%s", chain, body)
		}
	}
}

// TestParseFingerprintRejectsUnalignedText is the regression for a fuzz finding:
// the parser used to TrimSpace the value, so "cg:fingerprint=\f0" produced the
// fingerprint "0" - a listing that never carried a marker value could be reported
// as a matching ruleset, which is exactly the drift check being wrong in the
// dangerous direction.
func TestParseFingerprintRejectsUnalignedText(t *testing.T) {
	for _, in := range []string{
		"cg:fingerprint=\f0",
		"cg:fingerprint=  sha256:x",
		"cg:fingerprint=\t",
		"cg:fingerprint=",
	} {
		if v, err := ParseFingerprint(in); err == nil {
			t.Fatalf("ParseFingerprint(%q) = %q, want an error", in, v)
		}
	}
	if v, err := ParseFingerprint("cg:fingerprint=\"sha256:x\" }"); err != nil || v != "sha256:x" {
		t.Fatalf("quoted form = %q, %v", v, err)
	}
	if v, err := ParseFingerprint("return comment \"cg:fingerprint=sha256:abc\""); err != nil || v != "sha256:abc" {
		t.Fatalf("live form = %q, %v", v, err)
	}
}

// TestRenderCarriesTheAntiAbuseBaseline pins the two unconditional protections: an
// invalid-state drop in both chains and a new-connection ceiling on input. They are
// not policy-controlled on purpose - a policy must not be able to disable them.
func TestRenderCarriesTheAntiAbuseBaseline(t *testing.T) {
	script, err := Render(compiledLinux(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for _, chain := range []string{"input", "output"} {
		body := chainBody(t, script, chain)
		if !strings.Contains(body, "ct state invalid drop comment \"cg:invalid\"") {
			t.Fatalf("%s chain is missing the invalid-state drop:\n%s", chain, body)
		}
	}
	input := chainBody(t, script, "input")
	if !strings.Contains(input, "limit rate over 200/second burst 400 packets drop comment \"cg:syn-flood\"") {
		t.Fatalf("input chain is missing the new-connection ceiling:\n%s", input)
	}
	if strings.Contains(chainBody(t, script, "output"), "cg:syn-flood") {
		t.Fatal("the new-connection ceiling must only exist on input")
	}
}

// TestRenderCapsNewConnectionsPerSource pins the per-source ceiling: it uses a
// meter keyed on ip saddr, it only guards the input chain, and its budget is high
// enough that a normal client is never affected.
func TestRenderCapsNewConnectionsPerSource(t *testing.T) {
	script, err := Render(compiledLinux(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	input := chainBody(t, script, "input")
	if !strings.Contains(input, "meter cg_src { ip saddr limit rate over 50/second burst 100 packets } drop") {
		t.Fatalf("input chain is missing the per-source ceiling:\n%s", input)
	}
	if strings.Contains(chainBody(t, script, "output"), "cg_src") {
		t.Fatal("the per-source ceiling must only exist on input")
	}
	// The ceiling must not be reachable before the stateful shortcut, or every
	// established connection would be counted as a new one.
	if strings.Index(input, "ct state established,related accept") > strings.Index(input, "cg_src") {
		t.Fatal("the per-source meter must sit after the established shortcut")
	}
}

// TestRenderCapsConcurrentConnectionsPerSource pins the per-source concurrency
// ceiling: keyed on ip saddr, input-only, and after the stateful shortcut so
// established connections are never counted twice.
func TestRenderCapsConcurrentConnectionsPerSource(t *testing.T) {
	script, err := Render(compiledLinux(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	input := chainBody(t, script, "input")
	if !strings.Contains(input, "meter cg_conn { ip saddr ct count over 200 } drop") {
		t.Fatalf("input chain is missing the per-source connection ceiling:\n%s", input)
	}
	if strings.Contains(chainBody(t, script, "output"), "cg_conn") {
		t.Fatal("the connection ceiling must only exist on input")
	}
	if strings.Index(input, "ct state established,related accept") > strings.Index(input, "cg_conn") {
		t.Fatal("the connection ceiling must sit after the established shortcut")
	}
}

// TestRenderWithRespectsDisabledProtections pins that a switched-off protection is
// absent from the script instead of being emitted in a weaker form.
func TestRenderWithRespectsDisabledProtections(t *testing.T) {
	cp := compiledLinux(t)
	all := Hardening{InvalidDrop: true, SynRate: 200, SynBurst: 400, SourceRate: 50, SourceBurst: 100, SourceMaxConns: 200}
	withAll, err := RenderWith(cp, all)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	in := chainBody(t, withAll, "input")
	for _, want := range []string{"cg:invalid", "cg:syn-flood", "cg:src-flood", "cg:src-conn-limit"} {
		if !strings.Contains(in, want) {
			t.Fatalf("enabled profile is missing %q:\n%s", want, in)
		}
	}
	none := Hardening{}
	withNone, err := RenderWith(cp, none)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(withNone, "cg:invalid") || strings.Contains(withNone, "cg:syn-flood") || strings.Contains(withNone, "cg:src-flood") || strings.Contains(withNone, "cg:src-conn-limit") {
		t.Fatalf("a fully disabled profile still emits protections:\n%s", withNone)
	}
}
