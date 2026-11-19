package platform

// Traffic is the wire shape of one traffic sample: what the host carried, and
// which rules actually matched.
//
// It is deliberately separate from Stats. Stats answers "is the policy loaded"
// (a discrete fact that changes on apply); Traffic answers "what is flowing right
// now" (a continuous measurement that is meaningless without a time window). A
// caller that wants a verdict ratio reads the rule counters; a caller that wants a
// bandwidth graph reads the interface counters.
//
// Every counter is cumulative since boot (the kernel's own counters), and the
// *PerSecond fields are derived against the previous sample the collector took.
// A counter that went backwards (interface reset, rule reload) yields a rate of 0
// rather than a negative spike.
type Traffic struct {
	// At is when the sample was taken, RFC3339Nano UTC.
	At         string             `json:"at"`
	Interfaces []InterfaceTraffic `json:"interfaces"`
	Rules      []RuleTraffic      `json:"rules,omitempty"`
	Totals     TrafficTotals      `json:"totals"`
}

// InterfaceTraffic is one network interface's counters.
type InterfaceTraffic struct {
	Name      string `json:"name"`
	RxBytes   uint64 `json:"rxBytes"`
	RxPackets uint64 `json:"rxPackets"`
	RxErrors  uint64 `json:"rxErrors"`
	RxDropped uint64 `json:"rxDropped"`
	TxBytes   uint64 `json:"txBytes"`
	TxPackets uint64 `json:"txPackets"`
	TxErrors  uint64 `json:"txErrors"`
	TxDropped uint64 `json:"txDropped"`

	RxBytesPerSecond   float64 `json:"rxBytesPerSecond"`
	TxBytesPerSecond   float64 `json:"txBytesPerSecond"`
	RxPacketsPerSecond float64 `json:"rxPacketsPerSecond"`
	TxPacketsPerSecond float64 `json:"txPacketsPerSecond"`
}

// RuleTraffic is one rendered rule's hit counter.
//
// RuleID comes from the rule comment the renderer writes ("id=<id> prio=<n>"), so
// it survives a ruleset reload and lines up with the audit trail and the policy
// document. Action is the rule's terminal verdict ("accept"/"drop").
type RuleTraffic struct {
	RuleID  string `json:"ruleId"`
	Action  string `json:"action"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`

	PacketsPerSecond float64 `json:"packetsPerSecond"`
	BytesPerSecond   float64 `json:"bytesPerSecond"`
}

// TrafficTotals sums the interfaces, which is what an operator usually graphs.
type TrafficTotals struct {
	RxBytes   uint64 `json:"rxBytes"`
	TxBytes   uint64 `json:"txBytes"`
	RxPackets uint64 `json:"rxPackets"`
	TxPackets uint64 `json:"txPackets"`
	// AllowedPackets and DeniedPackets come from the rule counters; they are
	// zero when the deployment cannot read per-rule counters.
	AllowedPackets uint64 `json:"allowedPackets"`
	DeniedPackets  uint64 `json:"deniedPackets"`

	RxBytesPerSecond   float64 `json:"rxBytesPerSecond"`
	TxBytesPerSecond   float64 `json:"txBytesPerSecond"`
	RxPacketsPerSecond float64 `json:"rxPacketsPerSecond"`
	TxPacketsPerSecond float64 `json:"txPacketsPerSecond"`
}
