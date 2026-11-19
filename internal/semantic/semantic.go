// Package semantic implements the cross-platform semantic contract: the shared,
// language-independent fixture (testdata/semantic) plus the fingerprint and
// comparison machinery that CI uses to prove G3 (semantic consistency).
//
// Nothing in this package knows how to talk to a platform. It only evaluates a
// CompiledPolicy against a Packet, which lets the nftables model and the WFP
// model answer the same questions and be diffed mechanically.
package semantic

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/crossguard/crossguard/internal/platform"
)

// Protocol and action literals used by the platform models. They mirror the
// policy vocabulary so the models read like the fixture.
const (
	ProtoTCP  = "tcp"
	ProtoUDP  = "udp"
	ProtoICMP = "icmp"
	ProtoAny  = "any"

	Allow = "allow"
	Deny  = "deny"
)

// EstablishedRuleID is the shared synthetic rule ID used by both platform models
// for the stateful shortcut ("ct state established / ALE established"). The ID
// must be identical on both sides, otherwise the contract would report a
// divergence on every established packet and hide the real ones.
const EstablishedRuleID = "established"

// Packet is a synthetic packet used by the fixture.
type Packet struct {
	ID        string `json:"id"`
	Direction string `json:"direction"`
	Protocol  string `json:"protocol"`
	Src       string `json:"src"`
	Dst       string `json:"dst"`
	Dport     int    `json:"dport"`
	State     string `json:"state"` // new | established
	// Process is the executable that owns the socket. Linux cannot match it with
	// nftables in this MVP, so the nftables model refuses to match such rules and
	// the Linux compiler rejects them outright (L3 preflight).
	Process string `json:"process"`
	// Fragment is "" (atomic datagram), "first" (carries the L4 header) or
	// "subsequent" (payload only). Both models must treat a later fragment's
	// port condition as unsatisfiable, otherwise fragmentation would bypass a
	// port-based allow.
	Fragment string `json:"fragment,omitempty"`
}

// Verdict is the outcome of evaluating one packet against one compiled policy.
type Verdict struct {
	Action string `json:"action"`
	RuleID string `json:"ruleId"`
}

// Evaluator is implemented by each platform model.
type Evaluator interface {
	// Name returns "linux" or "windows".
	Name() string
	// Evaluate decides the packet. It must model the platform's real matching
	// order (nftables: first match wins; WFP: highest weight wins, block beats
	// permit at equal weight).
	Evaluate(p platform.CompiledPolicy, pkt Packet) Verdict
}

// Fingerprint hashes the semantic content of a compiled policy. Platform field,
// weights and syntax are excluded on purpose: if the Linux and Windows compiled
// artefacts describe the same behaviour they must produce the same digest, and
// a drift between them becomes a CI failure rather than a code review opinion.
func Fingerprint(p platform.CompiledPolicy) string {
	var b strings.Builder
	b.WriteString("cg-semantics/1\n")
	b.WriteString("policy=" + p.PolicyName + "\n")
	b.WriteString("version=" + fmt.Sprint(p.Version) + "\n")
	b.WriteString("default=" + p.Default + "\n")
	b.WriteString("stateful=" + fmt.Sprint(p.Stateful) + "\n")

	// Rule order is semantic (first match wins on Linux), so it is preserved.
	for _, r := range p.Rules {
		b.WriteString("rule=" + strings.Join([]string{
			r.ID,
			fmt.Sprint(r.Priority),
			r.Direction,
			r.Action,
			r.Protocol,
			r.Source,
			r.Destination,
			portToken(r),
			processToken(r.Process),
			fmt.Sprint(r.Log),
		}, "|") + "\n")
	}

	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Checksum hashes the canonical policy document a compiled policy came from.
func Checksum(canonicalJSON []byte) string {
	sum := sha256.Sum256(canonicalJSON)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func portToken(r platform.CompiledRule) string {
	if r.PortAny {
		return "port=any"
	}
	return fmt.Sprintf("port=%d-%d", r.PortMin, r.PortMax)
}

func processToken(p string) string {
	if p == "" {
		return "process=*"
	}
	return "process=" + p
}

// SortedByWeight returns indices of rules ordered by descending weight (WFP
// evaluation order). Ties keep declaration order, and the caller is expected to
// have rejected conflicting equal-priority rules at L2.
func SortedByWeight(rules []platform.CompiledRule) []int {
	idx := make([]int, len(rules))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		return rules[idx[a]].Weight > rules[idx[b]].Weight
	})
	return idx
}
