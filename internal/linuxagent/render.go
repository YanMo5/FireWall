// Package linuxagent implements the Linux data plane: an nftables ruleset
// renderer plus the six-step safe-apply protocol mandated by AI_CONTEXT.md 10.2.
//
// The step order is not advisory. internal/linuxagent/plane_test.go asserts the
// exact command sequence, the session state machine refuses out-of-order calls,
// and CI fails if the order changes:
//
//	1  nft --check --file candidate.nft
//	2  nft list ruleset                    (audit snapshot + empty/fail-open guard)
//	   nft list table inet cg              (scoped restore point)
//	   rollback.nft = destroy table inet cg + that table, one transaction
//	2b nft --check --file rollback.nft      (prove the net can be loaded)
//	3  systemd-run --unit=nft-rollback --on-active=5min nft --file rollback.nft
//	4  nft --file candidate.nft            (timer re-checked active first)
//	5  management-channel probe (external to the agent)
//	6  systemctl stop nft-rollback.timer   (verified with is-active)
package linuxagent

import (
	"fmt"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/semantic"
)

// TableName is the dedicated table CrossGuard owns. Everything the agent does is
// scoped to it, so it can never destroy unrelated host rules.
const TableName = "cg"

// RollbackUnit is the systemd transient unit used to arm the rollback.
const RollbackUnit = "nft-rollback"

// DefaultArmDuration is the rollback window (AI_CONTEXT.md 10.2).
const DefaultArmDuration = 5 * time.Minute

// MarkerChain is an inert chain (no hook, nothing jumps to it) whose only rule
// carries the drift-detection marker.
//
// It exists because `nft list ruleset` only prints comments that were stored in
// the kernel: a `# cg:fingerprint=...` line in the input file is discarded at
// load time, so a parser looking for it would report "not managed by CrossGuard"
// on every real host — i.e. drift detection would silently never work. A rule
// comment does survive into the listing, which is what CheckDrift reads.
const MarkerChain = "cgmeta"

// FingerprintMarker is the marker key, used both in the file header (for humans
// reading candidate.nft) and in the rule comment (for CheckDrift).
const FingerprintMarker = "cg:fingerprint"

// Render produces the nftables script for a compiled policy.
//
// Four rules are encoded here and verified by tests:
//   - the script never contains "flush ruleset": replacing the whole ruleset
//     would leave an empty, allow-everything state if the next statement failed;
//   - the script only destroys/creates the CrossGuard table, inside a single nft
//     transaction, so the swap is atomic yet scoped;
//   - every rule is pinned to IPv4 (meta nfproto ipv4) and IPv6 is dropped
//     explicitly, because the policy language cannot express v6 and an inet table
//     would otherwise let a wildcard v4 allow match v6 traffic as well;
//   - loopback is not special-cased: an implicit "iif lo accept" would override
//     every deny rule on 127.0.0.1 while staying invisible to the semantic
//     models, which is exactly the silent widening this project forbids. A
//     policy that needs loopback traffic allows it explicitly.
func Render(p platform.CompiledPolicy) (string, error) {
	if p.Default != semantic.Allow && p.Default != semantic.Deny {
		return "", fmt.Errorf("linuxagent: compiled policy has invalid default action %q", p.Default)
	}
	if p.SemanticFingerprint == "" {
		return "", fmt.Errorf("linuxagent: refusing to render an unfingerprinted policy")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# CrossGuard generated ruleset - do not edit\n")
	fmt.Fprintf(&b, "# cg:policy=%s cg:version=%d %s=%s\n", p.PolicyName, p.Version, FingerprintMarker, p.SemanticFingerprint)
	fmt.Fprintf(&b, "# rollback is armed by systemd-run before this file is loaded\n\n")
	fmt.Fprintf(&b, "destroy table inet %s\n", TableName)
	fmt.Fprintf(&b, "table inet %s {\n", TableName)

	for _, chain := range []struct {
		name      string
		hook      string
		direction string
	}{
		{"input", "input", "inbound"},
		{"output", "output", "outbound"},
	} {
		fmt.Fprintf(&b, "\tchain %s {\n", chain.name)
		fmt.Fprintf(&b, "\t\ttype filter hook %s priority 0; policy %s;\n", chain.hook, verdict(p.Default))
		// IPv6 is outside the policy language, so it is refused explicitly instead
		// of being reachable through an IPv4 wildcard: in an inet table a rule
		// without an address family matches both.
		fmt.Fprintf(&b, "\t\tmeta nfproto ipv6 drop comment %q\n", "cg:ipv6-unmodelled")
		if p.Stateful {
			b.WriteString("\t\tct state established,related accept\n")
		}
		// Anti-abuse baseline. These are unconditional platform protections, not
		// policy: they cannot be expressed per rule and they must not be switched
		// off by a policy change, so they sit next to the stateful shortcut.
		//
		//   invalid: packets that match no connection and no state are dropped
		//            instead of falling through to the default action, which would
		//            let a malformed-packet flood reach the ruleset at all.
		//   syn: one global ceiling on new-connection rate. A host forwarding a
		//        SYN flood to a local service would otherwise spend its connection
		//        table on packets the policy is about to reject anyway.
		b.WriteString("\t\tct state invalid drop comment \"cg:invalid\"\n")
		if chain.name == "input" {
			b.WriteString("\t\ttcp flags & (fin|syn|rst|ack) == syn ct state new limit rate over 200/second burst 400 packets drop comment \"cg:syn-flood\"\n")
			// Per-source ceiling: one peer cannot open an unbounded number of new
			// connections per second. This is what stops a single host from turning
			// credential spraying or port scanning into a self-inflicted connection
			// table exhaustion. The budget is deliberately generous (50/s) so normal
			// clients, package mirrors and load generators are unaffected.
			b.WriteString("\t\tct state new meter cg_src { ip saddr limit rate over 50/second burst 100 packets } drop comment \"cg:src-flood\"\n")
			// Concurrent-connection ceiling per source. The rate limit above bounds
			// how fast a peer can open connections; this bounds how many it can hold
			// open at once, which is the dimension a slow-read / slowloris client
			// abuses. 200 is generous for a real client and still far below what a
			// connection-table exhaustion needs.
			b.WriteString("\t\tct state new meter cg_conn { ip saddr ct count over 200 } drop comment \"cg:src-conn-limit\"\n")
		}
		for _, r := range p.Rules {
			if r.Direction != "both" && r.Direction != chain.direction {
				continue
			}
			fmt.Fprintf(&b, "\t\t%s\n", ruleExpr(r, p))
		}
		b.WriteString("\t}\n")
	}

	// Forwarding is not a feature of this release: it stays closed unconditionally.
	fmt.Fprintf(&b, "\tchain forward {\n\t\ttype filter hook forward priority 0; policy drop;\n\t}\n")

	// The marker must be a rule comment, not just the header above. The chain is
	// inert: it has no hook and no rule jumps to it, so it can never touch a
	// packet. `return` gives the rule a body with a deterministic listing form
	// ("return comment \"cg:fingerprint=...\""), unlike a counter, whose printed
	// "counter packets N bytes M" form would also have to be re-loadable: the
	// rollback file embeds this table verbatim.
	fmt.Fprintf(&b, "\tchain %s {\n", MarkerChain)
	fmt.Fprintf(&b, "\t\treturn comment %q\n", FingerprintMarker+"="+p.SemanticFingerprint)
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func ruleExpr(r platform.CompiledRule, p platform.CompiledPolicy) string {
	// Pin every rule to IPv4. Without this, a rule whose source is "any" emits no
	// address condition at all and therefore matches IPv6 packets in an inet
	// table, which is broader than the compiled policy says.
	parts := make([]string, 0, 7)
	parts = append(parts, "meta nfproto ipv4")
	if r.Protocol != semantic.ProtoAny {
		parts = append(parts, "meta l4proto "+r.Protocol)
	}
	if r.Source != "0.0.0.0/0" {
		parts = append(parts, "ip saddr "+r.Source)
	}
	if r.Destination != "0.0.0.0/0" {
		parts = append(parts, "ip daddr "+r.Destination)
	}
	if !r.PortAny {
		parts = append(parts, fmt.Sprintf("%s dport %s", r.Protocol, portExpr(r)))
	}
	// A counter per rule is what makes "which rule actually matched" answerable
	// from the kernel instead of from a packet log. It counts packets that reach
	// the statement, so it sits after the match conditions and before the verdict.
	parts = append(parts, "counter")
	if r.Log {
		parts = append(parts, fmt.Sprintf("log prefix %q level info", logPrefix(p, r)))
	}
	parts = append(parts, verdict(r.Action), fmt.Sprintf("comment %q", fmt.Sprintf("id=%s prio=%d", r.ID, r.Priority)))
	return strings.Join(parts, " ")
}

func portExpr(r platform.CompiledRule) string {
	if r.PortMin == r.PortMax {
		return fmt.Sprintf("%d", r.PortMin)
	}
	return fmt.Sprintf("%d-%d", r.PortMin, r.PortMax)
}

func logPrefix(p platform.CompiledPolicy, r platform.CompiledRule) string {
	return fmt.Sprintf("CG policy=%s version=%d rule=%s ", p.PolicyName, p.Version, r.ID)
}

func verdict(a string) string {
	if a == semantic.Allow {
		return "accept"
	}
	return "drop"
}

// ParseFingerprint extracts the drift marker from `nft list ruleset` output so
// an agent can detect drift between the live ruleset and the version it last
// confirmed (AI_CONTEXT.md 13.3 item 5).
//
// The marker is emitted twice by Render: once in the candidate file's header
// (for humans) and once as a rule comment in MarkerChain. Only the rule comment
// reaches the kernel, so that is the form a live listing contains:
//
//	chain cgmeta {
//		return comment "cg:fingerprint=sha256:..."
//	}
//
// Both forms are accepted here — the bare one keeps ParseFingerprint usable on
// the candidate file itself (and on audit copies), the quoted one is the real
// host case.
func ParseFingerprint(listing string) (string, error) {
	key := FingerprintMarker + "="
	for _, line := range strings.Split(listing, "\n") {
		idx := strings.Index(line, key)
		if idx < 0 {
			continue
		}
		// The value is what immediately follows the marker, optionally behind one
		// opening quote (the cg:fingerprint="..." form some tools print). It is never
		// trimmed: a space or control byte there means this occurrence is not a
		// marker value, and skipping the line is the honest answer. Trimming used to
		// manufacture a fingerprint out of the text after the marker (fuzzing found
		// cg:fingerprint=\f0 -> "0"), which is how a listing that never matched
		// could be reported as a matching ruleset.
		value := line[idx+len(key):]
		if strings.HasPrefix(value, "\"") {
			value = value[1:]
		}
		if end := strings.IndexAny(value, "\" \t\v\f;,}]\r\n"); end >= 0 {
			value = value[:end]
		}
		if value != "" {
			return value, nil
		}
	}
	return "", fmt.Errorf("linuxagent: no %s marker in ruleset listing (ruleset not managed by CrossGuard?)", FingerprintMarker)
}
