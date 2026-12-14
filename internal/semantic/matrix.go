package semantic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// Fragment probe values for Packet.Fragment.
const (
	// FragmentFirst is the first fragment: it carries the L4 header, so port
	// conditions are decidable.
	FragmentFirst = "first"
	// FragmentSubsequent is any later fragment: the L4 header is absent, so a
	// port condition can never be satisfied. Both models must agree that such a
	// packet falls through to the next rule (fail-closed), otherwise a sender
	// could bypass a port-based allow by fragmenting.
	FragmentSubsequent = "subsequent"
)

// MatrixPoint is one sampled packet with a stable, human-readable identifier.
// The ID is derived from the packet contents, so a divergence can be replayed
// by hand and a reordering of the generator does not rename points.
type MatrixPoint struct {
	ID     string `json:"id"`
	Why    string `json:"why"`
	Packet Packet `json:"packet"`
}

// MatrixDiff records a point on which the two target models disagree. It is the
// L3 verdict: the policy must not be published.
type MatrixDiff struct {
	CaseID  string  `json:"caseId"`
	PointID string  `json:"pointId"`
	Why     string  `json:"why"`
	Linux   Verdict `json:"linux"`
	Windows Verdict `json:"windows"`
}

// MatrixReport is the machine-readable outcome of the sampling preflight.
//
// Diffs are never excused by KnownDivergences: the fixture's declared
// divergences describe individual hand-written packets, while a matrix diff is
// an unexplained semantic drift that must be fixed on one side.
type MatrixReport struct {
	Cases    int          `json:"cases"`
	Points   int          `json:"points"`
	Diffs    []MatrixDiff `json:"diffs"`
	Failures []string     `json:"failures"`
}

// OK reports whether the sampling preflight passed.
func (r MatrixReport) OK() bool { return len(r.Diffs) == 0 && len(r.Failures) == 0 }

// Matrix runs the differential preflight: every valid fixture case is compiled
// for both targets and sampled along the decision boundaries of its own rules
// (CIDR edges, port range endpoints, protocol/direction expansion, connection
// state and fragmentation). Any disagreement is reported, never tolerated.
func (f Fixture) Matrix(compile CompileFunc, evals ...Evaluator) (MatrixReport, error) {
	rep := MatrixReport{}
	byName := map[string]Evaluator{}
	for _, e := range evals {
		if e == nil {
			return rep, errors.New("nil evaluator")
		}
		byName[e.Name()] = e
	}
	linux, okL := byName[string(platform.TargetLinux)]
	windows, okW := byName[string(platform.TargetWindows)]
	if !okL || !okW {
		return rep, fmt.Errorf("need both linux and windows evaluators, got %v", keys(byName))
	}

	for _, c := range f.Cases {
		rep.Cases++
		linuxCP, errL := compile(platform.TargetLinux, c.Policy)
		if errL != nil {
			rep.Failures = append(rep.Failures, fmt.Sprintf("case %s: linux compile: %v", c.ID, errL))
			continue
		}
		winCP, errW := compile(platform.TargetWindows, c.Policy)
		if errW != nil {
			rep.Failures = append(rep.Failures, fmt.Sprintf("case %s: windows compile: %v", c.ID, errW))
			continue
		}
		if linuxCP.SemanticFingerprint != winCP.SemanticFingerprint {
			// Sampling a pair of artefacts that already describe different
			// behaviour would produce noise, not a diagnosis.
			rep.Failures = append(rep.Failures, fmt.Sprintf("case %s: fingerprint mismatch before sampling (linux %s, windows %s)",
				c.ID, linuxCP.SemanticFingerprint, winCP.SemanticFingerprint))
			continue
		}

		points := GenerateMatrix(c.Policy)
		rep.Points += len(points)
		for _, pt := range points {
			lv := linux.Evaluate(linuxCP, pt.Packet)
			wv := windows.Evaluate(winCP, pt.Packet)
			if lv == wv {
				continue
			}
			rep.Diffs = append(rep.Diffs, MatrixDiff{
				CaseID: c.ID, PointID: pt.ID, Why: pt.Why, Linux: lv, Windows: wv,
			})
		}
	}
	return rep, nil
}

// GenerateMatrix derives the sampling set from the policy itself, so a new rule
// shape cannot be added without the boundaries it introduces being exercised.
// The generator is deterministic: same policy in, same points out.
func GenerateMatrix(p policy.Policy) []MatrixPoint {
	g := &matrixGen{seen: map[string]bool{}}

	// Global probes: address extremes that no rule mentions, to prove that the
	// default action is the same on both sides.
	for _, addr := range []string{"0.0.0.0", "255.255.255.255", "127.0.0.1", "192.0.2.1"} {
		for _, dir := range []string{"inbound", "outbound"} {
			g.add("global", "default-action probe",
				Packet{Direction: dir, Protocol: ProtoTCP, Src: addr, Dst: addr, Dport: 0, State: "new"})
			g.add("global", "default-action probe (top port)",
				Packet{Direction: dir, Protocol: ProtoTCP, Src: addr, Dst: addr, Dport: 65535, State: "new"})
		}
	}

	// Sample the expanded rules: a catalog service is enforced as a rule, so the
	// L3 preflight has to exercise its boundaries too.
	for _, r := range p.Expanded().Spec.Rules {
		m, err := r.Match()
		if err != nil {
			// Invalid rules never reach L3; the compiler already refused them.
			continue
		}
		srcFirst := m.Src.Masked().Addr().String()
		dstFirst := m.Dst.Masked().Addr().String()

		// CIDR edges: the first and last address inside the prefix match, the
		// adjacent addresses outside it must not. This is the case an
		// "start of range" bug in either matcher hides.
		for _, src := range boundaryAddrs(m.Src) {
			g.add(r.ID, "source CIDR edge", Packet{
				Direction: directionFor(m.Direction), Protocol: protocolFor(m.Protocol),
				Src: src, Dst: dstFirst, Dport: portProbe(m.Port), State: "new",
			})
		}
		for _, dst := range boundaryAddrs(m.Dst) {
			g.add(r.ID, "destination CIDR edge", Packet{
				Direction: directionFor(m.Direction), Protocol: protocolFor(m.Protocol),
				Src: srcFirst, Dst: dst, Dport: portProbe(m.Port), State: "new",
			})
		}

		// Port range endpoints, protocol expansion, direction expansion,
		// connection state and fragmentation, on one canonical address pair.
		for _, port := range portProbes(m.Port) {
			for _, proto := range protocolProbes(m.Protocol) {
				for _, dir := range directionProbes(m.Direction) {
					for _, state := range stateProbes() {
						g.add(r.ID, "port/protocol/direction/state grid", Packet{
							Direction: dir, Protocol: proto, Src: srcFirst, Dst: dstFirst,
							Dport: port, State: state,
						})
					}
					if !m.Port.Any {
						// A later fragment has no L4 header, so the port
						// condition must not be satisfiable.
						g.add(r.ID, "fragmentation fail-closed", Packet{
							Direction: dir, Protocol: proto, Src: srcFirst, Dst: dstFirst,
							Dport: port, State: "new", Fragment: FragmentSubsequent,
						})
					}
				}
			}
		}
	}
	return g.points
}

type matrixGen struct {
	points []MatrixPoint
	seen   map[string]bool
}

func (g *matrixGen) add(ruleID, why string, pkt Packet) {
	key := fmt.Sprintf("%s|%s|%s|%s|%d|%s|%s", pkt.Direction, pkt.Protocol, pkt.Src, pkt.Dst, pkt.Dport, pkt.State, pkt.Fragment)
	if g.seen[key] {
		return
	}
	g.seen[key] = true
	id := ruleID + "/d=" + pkt.Direction + "/p=" + pkt.Protocol + "/s=" + pkt.Src + "/t=" + pkt.Dst +
		"/dp=" + strconv.Itoa(pkt.Dport) + "/st=" + pkt.State
	if pkt.Fragment != "" {
		id += "/frag=" + pkt.Fragment
	}
	g.points = append(g.points, MatrixPoint{ID: id, Why: why, Packet: pkt})
}

// boundaryAddrs returns the first and last address of the prefix plus the two
// adjacent addresses outside it (when they exist).
func boundaryAddrs(p netip.Prefix) []string {
	if !p.IsValid() || !p.Addr().Is4() {
		return nil
	}
	first := p.Masked().Addr()
	last := lastAddr(p)
	out := []string{first.String(), last.String()}
	if prev := first.Prev(); prev.IsValid() && !p.Contains(prev) {
		out = append(out, prev.String())
	}
	if next := last.Next(); next.IsValid() && !p.Contains(next) {
		out = append(out, next.String())
	}
	return out
}

// lastAddr returns the highest address inside the prefix (the broadcast address
// of a subnet).
func lastAddr(p netip.Prefix) netip.Addr {
	raw := p.Masked().Addr().As4()
	v := binary.BigEndian.Uint32(raw[:])
	if bits := p.Bits(); bits < 32 {
		v |= ^uint32(0) >> uint(bits)
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// portProbes returns the range endpoints and their immediate neighbours, so an
// off-by-one in either matcher is visible.
func portProbes(p policy.PortRange) []int {
	if p.Any {
		return []int{0, 1, 65535}
	}
	seen := map[int]bool{}
	out := make([]int, 0, 4)
	for _, v := range []int{int(p.Min) - 1, int(p.Min), int(p.Max), int(p.Max) + 1} {
		if v < 0 || v > 65535 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func portProbe(p policy.PortRange) int {
	if p.Any {
		return 443
	}
	return int(p.Min)
}

func protocolProbes(p policy.Protocol) []string {
	switch p {
	case policy.ProtoAny:
		return []string{ProtoTCP, ProtoUDP, ProtoICMP}
	case "":
		return []string{ProtoTCP}
	default:
		return []string{string(p)}
	}
}

func protocolFor(p policy.Protocol) string {
	if p == "" || p == policy.ProtoAny {
		return ProtoTCP
	}
	return string(p)
}

func directionProbes(d policy.Direction) []string {
	if d == policy.DirectionBoth {
		return []string{string(policy.DirectionInbound), string(policy.DirectionOutbound)}
	}
	if d == "" {
		return []string{string(policy.DirectionInbound)}
	}
	return []string{string(d)}
}

func directionFor(d policy.Direction) string { return directionProbes(d)[0] }

func stateProbes() []string { return []string{"new", "established"} }
