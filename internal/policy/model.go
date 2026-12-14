// Package policy implements the CrossGuard unified policy model (apiVersion
// firewall/v1) together with its L1 (schema) and L2 (static semantics)
// validation layers described in AI_CONTEXT.md sections 6.3 and 9.
//
// The model is deliberately platform neutral: it never mentions nftables or
// WFP constructs. Platform specific meaning is produced by internal/compiler,
// and cross-platform equivalence is proven by internal/semantic contract tests.
package policy

// APIVersionV1 is the only apiVersion understood by this build.
const APIVersionV1 = "firewall/v1"

// KindPolicy is the only kind understood by this build.
const KindPolicy = "Policy"

// Action is the terminal verdict a rule applies to matching traffic.
type Action string

// Supported actions. "deny" is the only safe default (fail-closed).
const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

// Valid reports whether a is a supported action.
func (a Action) Valid() bool { return a == ActionAllow || a == ActionDeny }

// Direction is the traffic direction a rule is evaluated in.
type Direction string

// Supported directions.
const (
	DirectionInbound  Direction = "inbound"
	DirectionOutbound Direction = "outbound"
	DirectionBoth     Direction = "both"
)

// Valid reports whether d is a supported direction.
func (d Direction) Valid() bool {
	return d == DirectionInbound || d == DirectionOutbound || d == DirectionBoth
}

// Covers reports whether d applies to traffic flowing in o.
func (d Direction) Covers(o Direction) bool {
	if d == DirectionBoth {
		return true
	}
	return d == o
}

// Protocol is the L3/L4 protocol selector of a rule.
type Protocol string

// Supported protocols. "any" means "no protocol condition".
const (
	ProtoTCP  Protocol = "tcp"
	ProtoUDP  Protocol = "udp"
	ProtoICMP Protocol = "icmp"
	ProtoAny  Protocol = "any"
)

// Valid reports whether p is a supported protocol.
func (p Protocol) Valid() bool {
	return p == ProtoTCP || p == ProtoUDP || p == ProtoICMP || p == ProtoAny
}

// IsPortProtocol reports whether the protocol carries L4 ports.
func (p Protocol) IsPortProtocol() bool { return p == ProtoTCP || p == ProtoUDP }

// Metadata identifies a policy and its monotonic version.
type Metadata struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// Rule is a single allow/deny statement.
//
// Priority is 1..65535 with lower numbers evaluated first. Declaration order
// breaks ties only for rules that cannot overlap (see validate.go: overlapping
// equal-priority rules are rejected at L2, because nftables resolves them by
// order while WFP resolves equal-weight block/permit in favour of block).
type Rule struct {
	ID          string    `json:"id"`
	Priority    int       `json:"priority"`
	Direction   Direction `json:"direction"`
	Action      Action    `json:"action"`
	Protocol    Protocol  `json:"protocol"`
	Source      string    `json:"source"`
	Destination string    `json:"destination"`
	Port        string    `json:"port"`
	Log         bool      `json:"log"`

	// Process selects the executable image (basename or absolute path).
	// Linux cannot express it with nftables alone, so the L3 preflight rejects
	// such rules for the linux target instead of silently dropping them.
	Process string `json:"process,omitempty"`

	// User is the reserved identity dimension (user name or Windows SID).
	// It is part of the model and of L1/L2 so tools can round-trip it, but no
	// data plane implements it in this release: both compilers refuse such a
	// rule with semantics.platform_unsupported instead of compiling a narrower
	// rule than the author wrote.
	User string `json:"user,omitempty"`
}

// Spec is the body of a policy.
type Spec struct {
	DefaultAction Action `json:"defaultAction"`

	// Services is the server service catalog (ADR-0006 S2): port, protocol and
	// allowed sources, expressed as a service instead of a five-tuple. Each
	// entry is expanded into ordinary inbound allow rules by Expanded(), so the
	// catalog cannot bypass validation, ordering or the L3 contract.
	Services []Service `json:"services,omitempty"`

	// Management declares the in-band channels this host is administered
	// through. When present, a policy whose own rules would cut one of them is
	// refused at compile time (ADR-0006 S1).
	Management []ManagementEndpoint `json:"management,omitempty"`

	Rules []Rule `json:"rules"`
}

// Policy is the root document of apiVersion firewall/v1.
type Policy struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Metadata   Metadata `json:"metadata"`
	Spec       Spec     `json:"spec"`
}
