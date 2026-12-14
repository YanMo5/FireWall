package windows

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// wfpGUID is the on-wire form of a Windows GUID. It is defined outside the
// windows-only files so the filter conversion can be tested on any platform.
type wfpGUID [16]byte

func wfpGUIDFrom(d1 uint32, d2, d3 uint16, d4 [8]byte) wfpGUID {
	var g wfpGUID
	binary.LittleEndian.PutUint32(g[0:], d1)
	binary.LittleEndian.PutUint16(g[4:], d2)
	binary.LittleEndian.PutUint16(g[6:], d3)
	copy(g[8:], d4[:])
	return g
}

// Well-known WFP layer and condition GUIDs (fwpmu.h). They are ABI constants:
// regenerating them would silently stop matching the documented layers.
var (
	layerALEConnectV4 = wfpGUIDFrom(0xc38d57d1, 0x05a7, 0x4c33, [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82})
	layerALEConnectV6 = wfpGUIDFrom(0x4a72393b, 0x319f, 0x44bc, [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4})
	layerALERecvV4    = wfpGUIDFrom(0xe1cd9fe7, 0xf4b5, 0x4273, [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50})
	layerALERecvV6    = wfpGUIDFrom(0xa3b42c97, 0x9f04, 0x4672, [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f})

	condIPProtocol     = wfpGUIDFrom(0x3971ef2b, 0x623e, 0x4f9a, [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7})
	condIPLocalPort    = wfpGUIDFrom(0x0c1ba1af, 0x5765, 0x453f, [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b})
	condIPRemotePort   = wfpGUIDFrom(0xc35a604d, 0xd22b, 0x4e1a, [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b})
	condIPLocalAddress = wfpGUIDFrom(0xd9ee00de, 0xc1ef, 0x4617, [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57})
	condIPRemoteAddr   = wfpGUIDFrom(0xb235ae9a, 0x1d64, 0x49b8, [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45})

	// CrossGuard's own provider and sublayer. Stable across releases so filters
	// from an older run can be attributed and cleaned up.
	wfpProviderKey = wfpGUIDFrom(0x5d8f0a11, 0x7c22, 0x4b3e, [8]byte{0x9a, 0x41, 0x2e, 0x97, 0x31, 0x6b, 0x0c, 0x55})
	wfpSubLayerKey = wfpGUIDFrom(0x5d8f0a12, 0x7c22, 0x4b3e, [8]byte{0x9a, 0x41, 0x2e, 0x97, 0x31, 0x6b, 0x0c, 0x55})
)

// FWP constants from fwptypes.h.
const (
	fwpActionBlock  = 0x00001001
	fwpActionPermit = 0x00001002

	fwpTypeUint8  = 1
	fwpTypeUint16 = 2
	fwpTypeUint32 = 3
	fwpTypeRange  = 20

	fwpMatchEqual = 0
	fwpMatchRange = 5
)

// wfpFilter is a platform-neutral description of one WFP filter. The windows
// file turns it into FWPM_FILTER0; tests can assert on this form without any
// privileged call.
type wfpFilter struct {
	Layer      wfpGUID
	Action     uint32
	Weight     uint64
	Conditions []wfpCondition
	RuleID     string
}

// wfpCondition is one filter condition. For a range, Type is the element type
// (Uint16/Uint32) and Lo/Hi are the inclusive endpoints in the byte order WFP
// expects (network order for addresses and ports).
type wfpCondition struct {
	Field wfpGUID
	Match uint32
	Type  uint32
	Lo    uint64
	Hi    uint64
}

// wfpState is the durable description of the ruleset this backend installed. It
// is both the snapshot format and the state file: filters are addressed by ID,
// so the list of IDs is part of the state.
type wfpState struct {
	Version       int                     `json:"version"`
	Policy        string                  `json:"policy,omitempty"`
	PolicyVersion int                     `json:"policyVersion,omitempty"`
	Default       string                  `json:"defaultAction,omitempty"`
	Rules         []platform.CompiledRule `json:"rules"`
	FilterIDs     []uint64                `json:"filterIds"`
	At            time.Time               `json:"at"`
}

// ValidateCompiledPolicy builds the WFP filter plan without touching the host.
// It is the Windows L4 substitute: the userland backend has no kernel parser to
// ask, so the honest dry-run answer is "the plan is complete and encodable",
// not "the kernel accepted it".
func ValidateCompiledPolicy(p platform.CompiledPolicy) (int, error) {
	fs, err := buildWFPFilters(p)
	if err != nil {
		return 0, err
	}
	return len(fs), nil
}

func (s wfpState) clone() wfpState {
	out := s
	out.Rules = append([]platform.CompiledRule(nil), s.Rules...)
	out.FilterIDs = append([]uint64(nil), s.FilterIDs...)
	return out
}

func encodeState(s wfpState) ([]byte, error) { return json.MarshalIndent(s, "", "  ") }

func decodeState(raw []byte) (wfpState, error) {
	var s wfpState
	if err := json.Unmarshal(raw, &s); err != nil {
		return wfpState{}, fmt.Errorf("windowsagent: decode wfp state: %w", err)
	}
	return s, nil
}

// buildWFPFilters converts a compiled Windows policy into WFP filters.
//
// Mapping rules:
//   - outbound rules live on ALE_AUTH_CONNECT_V4: source is the local address,
//     destination the remote address, and the rule port is the remote port;
//   - inbound rules live on ALE_AUTH_RECV_ACCEPT_V4: source is the remote
//     address, destination the local address, and the rule port is the local
//     port;
//   - a "both" rule produces one filter on each layer;
//   - a catch-all filter at weight 0 implements the default action, so any
//     unmatched flow gets the policy default instead of Windows' allow;
//   - IPv6 gets an unconditional block at both V6 layers: the policy language
//     cannot express v6, and silently allowing it would be wider than the
//     document.
func buildWFPFilters(p platform.CompiledPolicy) ([]wfpFilter, error) {
	if p.Default != platform.ActionDeny && p.Default != platform.ActionAllow {
		return nil, fmt.Errorf("windowsagent: invalid default action %q", p.Default)
	}
	defaultAction := uint32(fwpActionBlock)
	if p.Default == platform.ActionAllow {
		defaultAction = fwpActionPermit
	}
	out := make([]wfpFilter, 0, len(p.Rules)+4)
	for _, layer := range []wfpGUID{layerALEConnectV4, layerALERecvV4} {
		out = append(out, wfpFilter{Layer: layer, Action: defaultAction, Weight: 0, RuleID: "default"})
	}
	for _, layer := range []wfpGUID{layerALEConnectV6, layerALERecvV6} {
		out = append(out, wfpFilter{Layer: layer, Action: fwpActionBlock, Weight: 0, RuleID: "ipv6-unmodelled"})
	}
	for _, r := range p.Rules {
		weight := r.Weight
		if weight == 0 {
			// A Linux-target artefact has no weights. Refuse to invent an order:
			// WFP at equal weight lets block win, which would silently change the
			// verdict of equal-priority rules.
			return nil, fmt.Errorf("windowsagent: rule %q has no WFP weight", r.ID)
		}
		action := uint32(fwpActionBlock)
		if r.Action == platform.ActionAllow {
			action = fwpActionPermit
		}
		dirs := []string{r.Direction}
		if r.Direction == "both" {
			dirs = []string{"inbound", "outbound"}
		}
		for _, dir := range dirs {
			layer := layerALERecvV4
			if dir == "outbound" {
				layer = layerALEConnectV4
			}
			conds, err := wfpConditions(r, dir)
			if err != nil {
				return nil, fmt.Errorf("windowsagent: rule %q: %w", r.ID, err)
			}
			out = append(out, wfpFilter{Layer: layer, Action: action, Weight: weight, Conditions: conds, RuleID: r.ID})
		}
	}
	return out, nil
}

func wfpConditions(r platform.CompiledRule, dir string) ([]wfpCondition, error) {
	var out []wfpCondition
	if r.Protocol != "any" {
		var proto uint8
		switch r.Protocol {
		case "tcp":
			proto = 6
		case "udp":
			proto = 17
		case "icmp":
			proto = 1
		default:
			return nil, fmt.Errorf("unsupported protocol %q", r.Protocol)
		}
		out = append(out, wfpCondition{Field: condIPProtocol, Match: fwpMatchEqual, Type: fwpTypeUint8, Lo: uint64(proto)})
	}

	src, err := netip.ParsePrefix(r.Source)
	if err != nil {
		return nil, fmt.Errorf("source %q: %w", r.Source, err)
	}
	dst, err := netip.ParsePrefix(r.Destination)
	if err != nil {
		return nil, fmt.Errorf("destination %q: %w", r.Destination, err)
	}
	local, remote := src, dst
	portField := condIPRemotePort
	if dir == "inbound" {
		// ALE_AUTH_RECV_ACCEPT sees the server side as local: the policy source
		// is the remote address and its destination is the local address.
		local, remote = dst, src
		portField = condIPLocalPort
	}
	if local.Bits() > 0 {
		lo, hi := v4Range(local)
		out = append(out, wfpCondition{Field: condIPLocalAddress, Match: fwpMatchRange, Type: fwpTypeUint32, Lo: uint64(lo), Hi: uint64(hi)})
	}
	if remote.Bits() > 0 {
		lo, hi := v4Range(remote)
		out = append(out, wfpCondition{Field: condIPRemoteAddr, Match: fwpMatchRange, Type: fwpTypeUint32, Lo: uint64(lo), Hi: uint64(hi)})
	}
	if !r.PortAny {
		field := portField
		lo := uint16(r.PortMin)
		hi := uint16(r.PortMax)
		if lo == hi {
			out = append(out, wfpCondition{Field: field, Match: fwpMatchEqual, Type: fwpTypeUint16, Lo: uint64(networkPort(lo))})
		} else {
			out = append(out, wfpCondition{Field: field, Match: fwpMatchRange, Type: fwpTypeUint16,
				Lo: uint64(networkPort(lo)), Hi: uint64(networkPort(hi))})
		}
	}
	return out, nil
}

// v4Range returns the first and last address of an IPv4 prefix in the byte order
// WFP expects (network order carried in a UINT32).
func v4Range(p netip.Prefix) (uint32, uint32) {
	first := p.Masked().Addr().As4()
	lo := binary.LittleEndian.Uint32(first[:])
	bits := p.Bits()
	raw := lo
	if bits < 32 {
		// Compute the last address from the mask in address order, then convert.
		var mask uint32 = ^uint32(0) << uint(32-bits)
		hi := binary.BigEndian.Uint32(first[:]) | ^mask
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], hi)
		return lo, binary.LittleEndian.Uint32(b[:])
	}
	return lo, raw
}

// networkPort returns the port in the byte order WFP stores in a UINT16.
func networkPort(p uint16) uint16 { return p>>8 | p<<8 }
