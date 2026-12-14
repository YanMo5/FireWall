// Package linux implements the Linux data plane: an nftables ruleset
// renderer plus the six-step safe-apply protocol mandated by AI_CONTEXT.md 10.2.
//
// The step order is not advisory. internal/agent/linux/plane_test.go asserts the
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
package linux

import (
	"fmt"
	"sort"
	"strconv"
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

// BanSetName is the nftables set that holds brute-forcing source addresses.
// The name is stable (runbooks and the console cite it) and the set is per
// size/timeout bounded so it cannot be used to exhaust kernel memory.
const BanSetName = "cg_ban4"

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

// Per-rule log budget. This bounds journald volume under a rule-hit flood; the
// verdict rule that follows the logging rule is not rate-limited.
const (
	ruleLogRate  = "10/second"
	ruleLogBurst = "20"
)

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
//   - loopback is not special-cased by default: an implicit "iif lo accept"
//     would override every deny rule on 127.0.0.1 while staying invisible to the
//     semantic models. Hosts that need it must opt in with AllowLoopback, which
//     makes the widening explicit in the host configuration and in the script.
func Render(p platform.CompiledPolicy) (string, error) {
	return RenderWith(p, DefaultHardening())
}

// RenderWith renders with an explicit protection profile. Every protection that is
// switched off is simply absent from the script: a disabled rule cannot be
// "half on", and the absence is what the L4 check and the script checksum record.
func RenderWith(p platform.CompiledPolicy, h Hardening) (string, error) {
	return RenderWithOptions(p, h, RenderOptions{})
}

// RenderOptions are host-level coexistence switches. They are deliberately not
// part of the policy language: loopback and Docker bridges describe the host, not
// a firewall rule an operator should be able to hide in a policy document. The
// options are off by default, so an ordinary renderer keeps the strict
// "loopback is not special-cased" and "forward is closed" contract.
type RenderOptions struct {
	// AllowLoopback accepts traffic on lo in both directions. Needed on hosts
	// with local control panels, systemd-resolved and a loopback management
	// probe; it is a local-only widening and must be an explicit host choice.
	AllowLoopback bool
	// DockerForward accepts IPv4 traffic entering/leaving docker0 and br-*
	// bridges, so Docker's own NAT/filter tables can keep published containers
	// reachable. Docker's iptables-nft rules still apply; this only prevents the
	// CrossGuard forward drop from shadowing them.
	DockerForward bool
}

// RenderWithOptions renders with host coexistence switches.
func RenderWithOptions(p platform.CompiledPolicy, h Hardening, opts RenderOptions) (string, error) {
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

	// The brute-force ban set is declared before the chains because nftables
	// requires a set to exist before a rule may reference it. It is a dynamic,
	// timeout set: the kernel expires a banned address on its own, so an
	// unattended server cannot accumulate bans forever, and the agent needs no
	// timer of its own to lift them.
	banPorts := sanitizeBanPorts(h.BruteForce.Ports)
	banActive := h.BruteForce.Enabled && len(banPorts) > 0
	if banActive {
		fmt.Fprintf(&b, "\tset %s {\n", BanSetName)
		b.WriteString("\t\ttype ipv4_addr\n")
		b.WriteString("\t\tflags dynamic,timeout\n")
		fmt.Fprintf(&b, "\t\ttimeout %ds\n", h.BruteForce.BanSeconds)
		fmt.Fprintf(&b, "\t\tsize %d\n", h.BruteForce.MaxEntries)
		b.WriteString("\t}\n")
	}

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
		if opts.AllowLoopback {
			if chain.name == "input" {
				b.WriteString("\t\tiifname \"lo\" accept comment \"cg:loopback\"\n")
			} else {
				b.WriteString("\t\toifname \"lo\" accept comment \"cg:loopback\"\n")
			}
		}
		if chain.name == "output" && opts.DockerForward {
			b.WriteString("\t\tmeta nfproto ipv4 oifname \"docker0\" accept comment \"cg:docker-forward\"\n")
			b.WriteString("\t\tmeta nfproto ipv4 oifname \"br-*\" accept comment \"cg:docker-forward\"\n")
		}
		// IPv6 is outside the policy language, so it is refused explicitly instead
		// of being reachable through an IPv4 wildcard: in an inet table a rule
		// without an address family matches both.
		fmt.Fprintf(&b, "\t\tmeta nfproto ipv6 drop comment %q\n", "cg:ipv6-unmodelled")
		// A banned source is dropped before any allow can see it, including the
		// stateful shortcut: a half-open brute-force attempt must not inherit
		// the "established" acceptance of an earlier session. Inbound only: the
		// ban describes a remote attacker, so it must not filter this host's own
		// outbound traffic (a banned address could legitimately be a local one).
		if chain.name == "input" && banActive {
			fmt.Fprintf(&b, "\t\tip saddr @%s drop comment %q\n", BanSetName, "cg:bruteforce-ban")
		}
		if p.Stateful {
			b.WriteString("\t\tct state established,related accept\n")
		}
		// Anti-abuse baseline, driven by the host's hardening profile. A disabled
		// protection is omitted entirely rather than weakened.
		if h.InvalidDrop {
			b.WriteString("\t\tct state invalid drop comment \"cg:invalid\"\n")
		}
		if chain.name == "input" {
			// Malformed TCP flag combinations a conforming stack never sends
			// (null scan, FIN+SYN). They are dropped before any stateful match,
			// because some stacks classify them as "new" instead of "invalid".
			if h.MalformedDrop {
				b.WriteString("\t\ttcp flags & (fin|syn|rst|ack) == 0 drop comment \"cg:null-flags\"\n")
				b.WriteString("\t\ttcp flags & (syn|fin) == (syn|fin) drop comment \"cg:bad-flags\"\n")
			}
			if h.IcmpRate > 0 {
				fmt.Fprintf(&b, "\t\tmeta l4proto icmp icmp type echo-request limit rate over %d/second burst %d packets drop comment \"cg:icmp-flood\"\n", h.IcmpRate, h.IcmpBurst)
			}
			if h.UDPRate > 0 {
				fmt.Fprintf(&b, "\t\tmeta l4proto udp ct state new meter cg_udp { ip saddr limit rate over %d/second burst %d packets } drop comment \"cg:udp-flood\"\n", h.UDPRate, h.UDPBurst)
			}
			if h.HTTPRate > 0 {
				fmt.Fprintf(&b, "\t\ttcp dport { 80, 443 } ct state new meter cg_http { ip saddr limit rate over %d/second burst %d packets } drop comment \"cg:http-flood\"\n", h.HTTPRate, h.HTTPBurst)
			}
			if h.SynRate > 0 {
				fmt.Fprintf(&b, "\t\ttcp flags & (fin|syn|rst|ack) == syn ct state new limit rate over %d/second burst %d packets drop comment \"cg:syn-flood\"\n", h.SynRate, h.SynBurst)
			}
			if h.SourceRate > 0 {
				fmt.Fprintf(&b, "\t\tct state new meter cg_src { ip saddr limit rate over %d/second burst %d packets } drop comment \"cg:src-flood\"\n", h.SourceRate, h.SourceBurst)
			}
			if h.SourceMaxConns > 0 {
				fmt.Fprintf(&b, "\t\tct state new meter cg_conn { ip saddr ct count over %d } drop comment \"cg:src-conn-limit\"\n", h.SourceMaxConns)
			}
			// Brute-force detection (ADR-0006 S3): a source that exceeds the
			// attempt budget for the protected service ports is added to the ban
			// set for the kernel-managed timeout, and the offending packet is
			// dropped immediately. The rule is a per-source meter, so one loud
			// attacker cannot ban the whole internet - only itself.
			if banActive {
				fmt.Fprintf(&b, "\t\ttcp dport { %s } ct state new meter cg_bf { ip saddr limit rate over %d/minute burst %d packets } update @%s { ip saddr } drop comment %q\n",
					strings.Join(banPorts, ", "), h.BruteForce.AttemptsPerMinute, h.BruteForce.AttemptsPerMinute, BanSetName, "cg:bruteforce-detect")
			}
		}
		for _, r := range p.Rules {
			if r.Direction != "both" && r.Direction != chain.direction {
				continue
			}
			fmt.Fprintf(&b, "\t\t%s\n", ruleExpr(r, p))
		}
		b.WriteString("\t}\n")
	}

	// Forwarding is closed by default. DockerForward is an explicit host-level
	// coexistence switch: Docker's NAT/filter tables still decide container
	// traffic, but the CrossGuard forward drop must not shadow them.
	fmt.Fprintf(&b, "\tchain forward {\n\t\ttype filter hook forward priority 0; policy drop;\n")
	if opts.DockerForward {
		b.WriteString("\t\tmeta nfproto ipv6 drop comment \"cg:ipv6-unmodelled\"\n")
		b.WriteString("\t\tmeta nfproto ipv4 iifname \"docker0\" accept comment \"cg:docker-forward\"\n")
		b.WriteString("\t\tmeta nfproto ipv4 iifname \"br-*\" accept comment \"cg:docker-forward\"\n")
		b.WriteString("\t\tmeta nfproto ipv4 oifname \"docker0\" accept comment \"cg:docker-forward\"\n")
		b.WriteString("\t\tmeta nfproto ipv4 oifname \"br-*\" accept comment \"cg:docker-forward\"\n")
	}
	b.WriteString("\t}\n")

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
	verdictParts := append(append([]string{}, parts...),
		"counter", verdict(r.Action), fmt.Sprintf("comment %q", fmt.Sprintf("id=%s prio=%d", r.ID, r.Priority)))
	if !r.Log {
		return strings.Join(verdictParts, " ")
	}
	// A log statement cannot carry a rate limit without turning that limit into a
	// match on the verdict. Emit a separate logging rule with no verdict: packets
	// over the log budget simply fall through to the verdict rule, while the
	// verdict itself is never rate-limited.
	logParts := append(append([]string{}, parts...),
		"counter", "limit rate "+ruleLogRate+" burst "+ruleLogBurst+" packets",
		fmt.Sprintf("log prefix %q level info", logPrefix(p, r)))
	return strings.Join(logParts, " ") + "\n\t\t" + strings.Join(verdictParts, " ")
}

func portExpr(r platform.CompiledRule) string {
	if r.PortMin == r.PortMax {
		return fmt.Sprintf("%d", r.PortMin)
	}
	return fmt.Sprintf("%d-%d", r.PortMin, r.PortMax)
}

func logPrefix(p platform.CompiledPolicy, r platform.CompiledRule) string {
	// action is part of the prefix because the log statement sits before the
	// verdict; without it every /logs row would be an unactionable "observed".
	return fmt.Sprintf("CG policy=%s version=%d rule=%s action=%s ", p.PolicyName, p.Version, r.ID, actionName(r.Action))
}

func actionName(a string) string {
	if a == semantic.Allow {
		return "accept"
	}
	return "drop"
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

// Hardening is the renderer's view of the host protection profile. It mirrors the
// management model so the two can be mapped without importing each other.
type Hardening struct {
	InvalidDrop    bool
	SynRate        int
	SynBurst       int
	SourceRate     int
	SourceBurst    int
	SourceMaxConns int
	IcmpRate       int
	IcmpBurst      int
	UDPRate        int
	UDPBurst       int
	HTTPRate       int
	HTTPBurst      int
	MalformedDrop  bool
	// BruteForce is the timed ban for credential-guessing traffic (ADR-0006 S3).
	BruteForce BruteForce
}

// BruteForce is the renderer's view of the brute-force protection: which tcp
// service ports are watched, how many new connections per minute a single
// source may make before it is banned, and how long the ban lasts.
type BruteForce struct {
	Enabled           bool
	Ports             []int
	AttemptsPerMinute int
	BanSeconds        int
	MaxEntries        int
}

// DefaultHardening is the profile a host gets before any operator decision.
func DefaultHardening() Hardening {
	return Hardening{
		InvalidDrop: true, SynRate: 200, SynBurst: 400, SourceRate: 50, SourceBurst: 100, SourceMaxConns: 200,
		IcmpRate: 100, IcmpBurst: 200, UDPRate: 200, UDPBurst: 400, HTTPRate: 30, HTTPBurst: 60,
		MalformedDrop: true,
		BruteForce: BruteForce{
			Enabled: true, Ports: []int{22}, AttemptsPerMinute: 6, BanSeconds: 3600, MaxEntries: 65536,
		},
	}
}

// sanitizeBanPorts drops duplicates and impossible values and returns the ports
// sorted, so two runs of the renderer over the same profile emit byte-identical
// scripts (drift detection hashes the script).
func sanitizeBanPorts(ports []int) []string {
	seen := make(map[int]bool, len(ports))
	clean := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		clean = append(clean, p)
	}
	sort.Ints(clean)
	out := make([]string, len(clean))
	for i, p := range clean {
		out[i] = strconv.Itoa(p)
	}
	return out
}
