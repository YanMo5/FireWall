package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Code is a stable violation code. Codes are part of the management API
// contract (see AI_CONTEXT.md 8.3) and must not be renamed casually.
type Code string

// Violation codes produced by the policy validation layers.
const (
	// L1: syntax / schema.
	CodeMissingField  Code = "schema.missing_field"
	CodeInvalidValue  Code = "schema.invalid_value"
	CodeInvalidCIDR   Code = "schema.invalid_cidr"
	CodeInvalidPort   Code = "schema.invalid_port"
	CodeDuplicateID   Code = "schema.duplicate_rule_id"
	CodeUnsupportedV6 Code = "schema.unsupported_address_family"
	// CodeDuplicateService: two catalog entries with one name. The name becomes
	// the generated rule id, so a duplicate would silently shadow a service.
	CodeDuplicateService Code = "schema.duplicate_service"

	// L2: static semantics.
	CodePriorityConflict Code = "semantics.priority_conflict"
	CodeShadowedRule     Code = "semantics.shadowed_rule"
	CodeRedundantRule    Code = "semantics.redundant_rule"
	CodeUnreachableRule  Code = "semantics.unreachable_rule"

	// L3: cross-platform semantic preflight.
	CodePlatformUnsupported Code = "semantics.platform_unsupported"
)

// Layer reports which validation layer a code belongs to ("L1", "L2" or "L3").
func (c Code) Layer() string {
	if strings.HasPrefix(string(c), "schema.") {
		return "L1"
	}
	if c == CodePlatformUnsupported {
		return "L3"
	}
	return "L2"
}

// Status maps a code to the management API status documented in section 8.3.
func (c Code) Status() int {
	if c == CodePriorityConflict {
		return 409
	}
	return 422
}

// Blocking reports whether the code must stop compilation.
//
// A dead rule does not block. "deny 10.0.0.0/8 after deny any" changes no
// packet's fate, so refusing to compile it turned a style hint into a wall that
// rejected legitimate policies - overlapping deny rules are a normal way to write
// one. Every code that can change what a packet gets stays blocking.
func (c Code) Blocking() bool {
	switch c {
	case CodeRedundantRule:
		return false
	default:
		return true
	}
}

// Violation is a single, actionable validation finding.
type Violation struct {
	Code    Code   `json:"code"`
	Layer   string `json:"layer"`
	Field   string `json:"field,omitempty"`
	RuleID  string `json:"ruleId,omitempty"`
	Message string `json:"message"`
}

// Error implements error.
func (v Violation) Error() string {
	var b strings.Builder
	b.WriteString(string(v.Code))
	if v.RuleID != "" {
		b.WriteString(" rule=")
		b.WriteString(v.RuleID)
	}
	if v.Field != "" {
		b.WriteString(" field=")
		b.WriteString(v.Field)
	}
	b.WriteString(": ")
	b.WriteString(v.Message)
	return b.String()
}

// Violations is the ordered set of findings for one policy.
type Violations []Violation

// Error implements error.
func (vs Violations) Error() string {
	if len(vs) == 0 {
		return "no violations"
	}
	parts := make([]string, 0, len(vs))
	for _, v := range vs {
		parts = append(parts, v.Error())
	}
	return "policy validation failed: " + strings.Join(parts, "; ")
}

// Has reports whether code is present.
func (vs Violations) Has(code Code) bool {
	for _, v := range vs {
		if v.Code == code {
			return true
		}
	}
	return false
}

// Blocking returns the violations that must stop compilation.
func (vs Violations) Blocking() Violations {
	out := make(Violations, 0, len(vs))
	for _, v := range vs {
		if v.Code.Blocking() {
			out = append(out, v)
		}
	}
	return out
}

// Warnings returns the advisory findings (dead rules) that are reported but do
// not block. They are surfaced so an operator can clean the policy up, not so a
// publish can be refused over them.
func (vs Violations) Warnings() Violations {
	out := make(Violations, 0, len(vs))
	for _, v := range vs {
		if !v.Code.Blocking() {
			out = append(out, v)
		}
	}
	return out
}

// Codes returns the distinct codes in first-seen order.
func (vs Violations) Codes() []Code {
	seen := make(map[Code]bool, len(vs))
	out := make([]Code, 0, len(vs))
	for _, v := range vs {
		if seen[v.Code] {
			continue
		}
		seen[v.Code] = true
		out = append(out, v.Code)
	}
	return out
}

// errIPv6 marks addresses the MVP cannot express on both platforms.
var errIPv6 = errors.New("IPv6 is not supported in the MVP (nftables `ip saddr` / WFP V4 layers)")

// Match is the normalised match set of a rule. Compilers and the L3 preflight
// only reason about this form, so "10.0.0.5" and "10.0.0.5/32" cannot diverge
// per platform.
type Match struct {
	Direction Direction
	Protocol  Protocol
	Src       netip.Prefix
	Dst       netip.Prefix
	Port      PortRange
	Process   string
	User      string
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62})$`)
var idRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}$`)

// userRE accepts a login name or a Windows SID. It is deliberately narrow: a
// selector that cannot be expressed on a target must be caught before compile,
// not silently widened.
var userRE = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.-]{0,31}|S-1-[0-9-]{1,20})$`)

// Match normalises the rule.
func (r Rule) Match() (Match, error) {
	src, err := ParseAddress(r.Source)
	if err != nil {
		return Match{}, fmt.Errorf("source: %w", err)
	}
	dst, err := ParseAddress(r.Destination)
	if err != nil {
		return Match{}, fmt.Errorf("destination: %w", err)
	}
	port, err := ParsePort(r.Port)
	if err != nil {
		return Match{}, fmt.Errorf("port: %w", err)
	}
	return Match{
		Direction: r.Direction,
		Protocol:  r.Protocol,
		Src:       src,
		Dst:       dst,
		Port:      port,
		Process:   strings.TrimSpace(r.Process),
		User:      strings.TrimSpace(r.User),
	}, nil
}
