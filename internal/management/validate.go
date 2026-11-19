package management

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/engines/nftmodel"
	"github.com/crossguard/crossguard/internal/engines/wfpmodel"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
	"github.com/crossguard/crossguard/internal/semantic"
)

// Gate layers (AI_CONTEXT.md 6.3): L1 schema, L2 static semantics, L3
// cross-platform preflight, L4 agent dry-run. L1-L3 run in this process; L4 needs a
// real agent because only the target host's kernel knows whether it accepts the
// ruleset.
const (
	LayerL1 = "L1"
	LayerL2 = "L2"
	LayerL3 = "L3"
	LayerL4 = "L4"
)

// CodeCrossPlatformDrift is the L3 finding emitted when the Linux and Windows
// artefacts describe different behaviour: different fingerprints, or different
// verdicts on a sampled packet. It has no counterpart in internal/policy because
// policy knows nothing about targets.
const CodeCrossPlatformDrift policy.Code = "semantics.cross_platform_drift"

// GateResult is the outcome of one L1-L3 run for one document.
type GateResult struct {
	Policy      policy.Policy
	Linux       platform.CompiledPolicy
	Windows     platform.CompiledPolicy
	Checksum    string
	Fingerprint string
	Violations  policy.Violations
	// Warnings are findings that cannot change a packet's fate (a dead rule).
	// They are reported so the policy can be cleaned up, and they never block a
	// publish: refusing over them rejected legitimate policies.
	Warnings policy.Violations
	Matrix   semantic.MatrixReport
	Layers   []string
}

// OK reports whether the document passed every layer that was run.
func (g GateResult) OK() bool { return len(g.Violations) == 0 && g.Matrix.OK() }

// canonicalJSON returns the deterministic encoding used for checksum and storage.
func canonicalJSON(p policy.Policy) ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("management: canonicalise policy: %w", err)
	}
	return b, nil
}

// decodePolicyDocument parses a policy document strictly. Unknown fields are an
// error: a typo such as "defualtAction" must fail loudly instead of silently
// falling back to a zero value.
func decodePolicyDocument(doc []byte) (policy.Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	var p policy.Policy
	if err := dec.Decode(&p); err != nil {
		return policy.Policy{}, fmt.Errorf("not a firewall/v1 policy document: %w", err)
	}
	if dec.More() {
		return policy.Policy{}, errors.New("trailing data after the policy document")
	}
	return p, nil
}

// runGates executes L1, L2 and L3.
//
// L3 is where this project's premise is enforced from the API side: a policy that
// compiles on one platform but means something else on the other is refused before
// it can ever be applied, and the refusal is a 422 carrying the exact sampled
// packets that disagree — not a 500 and not a silent success.
func runGates(doc []byte) (GateResult, *Error) {
	p, err := decodePolicyDocument(doc)
	if err != nil {
		return GateResult{}, invalidArg("%v", err)
	}
	if _, err := canonicalJSON(p); err != nil {
		return GateResult{}, internalErr(err)
	}
	res := GateResult{
		Policy:   p,
		Layers:   []string{LayerL1, LayerL2},
		Checksum: semantic.Checksum(mustJSON(p)),
	}
	if p.Metadata.Name == "" {
		res.Violations = append(res.Violations, policy.Violation{
			Code: policy.CodeMissingField, Layer: LayerL1, Field: "metadata.name",
			Message: "metadata.name is required",
		})
	}
	for _, v := range p.Validate() {
		if v.Layer == "" {
			v.Layer = v.Code.Layer()
		}
		if v.Code.Blocking() {
			res.Violations = append(res.Violations, v)
			continue
		}
		res.Warnings = append(res.Warnings, v)
	}
	if len(res.Violations) > 0 {
		return res, gateError(res)
	}

	res.Layers = append(res.Layers, LayerL3)
	linux, err := compiler.Compile(platform.TargetLinux, p)
	if err != nil {
		res.Violations = appendViolations(res.Violations, err, platform.TargetLinux)
	}
	windows, err := compiler.Compile(platform.TargetWindows, p)
	if err != nil {
		res.Violations = appendViolations(res.Violations, err, platform.TargetWindows)
	}
	if len(res.Violations) > 0 {
		return res, gateError(res)
	}
	res.Linux, res.Windows = linux, windows
	res.Fingerprint = linux.SemanticFingerprint

	if linux.SemanticFingerprint != windows.SemanticFingerprint {
		// Sampling a pair that already disagrees produces noise, not a diagnosis.
		res.Violations = append(res.Violations, policy.Violation{
			Code: CodeCrossPlatformDrift, Layer: LayerL3,
			Message: fmt.Sprintf("compiled fingerprints differ (linux %s, windows %s)",
				linux.SemanticFingerprint, windows.SemanticFingerprint),
		})
		return res, gateError(res)
	}

	res.Matrix = sampleMatrix(p, linux, windows)
	if !res.Matrix.OK() {
		for _, d := range res.Matrix.Diffs {
			res.Violations = append(res.Violations, policy.Violation{
				Code: CodeCrossPlatformDrift, Layer: LayerL3, RuleID: d.CaseID,
				Message: fmt.Sprintf("packet %s (%s): linux %s/%s vs windows %s/%s",
					d.PointID, d.Why, d.Linux.Action, d.Linux.RuleID, d.Windows.Action, d.Windows.RuleID),
			})
		}
		return res, gateError(res)
	}
	return res, nil
}

// appendViolations records a compile failure as violations. A compiler refusal is
// always a policy finding (422), never an internal error: the compiler rejects
// policies it cannot express faithfully.
func appendViolations(dst policy.Violations, err error, target platform.Target) policy.Violations {
	var vs policy.Violations
	if errors.As(err, &vs) {
		for _, v := range vs {
			if v.Layer == "" {
				v.Layer = v.Code.Layer()
			}
			dst = append(dst, v)
		}
		return dst
	}
	return append(dst, policy.Violation{
		Code: policy.CodePlatformUnsupported, Layer: LayerL3,
		Message: fmt.Sprintf("%s target: %v", target, err),
	})
}

// sampleMatrix evaluates the policy's own decision boundaries with both platform
// models. Using the generator (rather than a fixed packet list) is what keeps this
// check honest when a new rule shape is introduced.
func sampleMatrix(p policy.Policy, linux, windows platform.CompiledPolicy) semantic.MatrixReport {
	rep := semantic.MatrixReport{Cases: 1}
	points := semantic.GenerateMatrix(p)
	rep.Points = len(points)
	le := nftmodel.Evaluator{}
	we := wfpmodel.Evaluator{}
	for _, pt := range points {
		lv := le.Evaluate(linux, pt.Packet)
		wv := we.Evaluate(windows, pt.Packet)
		if lv == wv {
			continue
		}
		rep.Diffs = append(rep.Diffs, semantic.MatrixDiff{
			CaseID: p.Metadata.Name, PointID: pt.ID, Why: pt.Why, Linux: lv, Windows: wv,
		})
	}
	return rep
}

// gateError converts a failed gate run into the documented status: 409 when the
// policy conflicts with itself on priority (an actionable conflict), 422 otherwise.
func gateError(res GateResult) *Error {
	status, code, msg := 422, CodeValidationFailed, "policy failed validation"
	for _, v := range res.Violations {
		if v.Code == policy.CodePriorityConflict {
			status, code, msg = 409, CodeConflict, "policy has a priority conflict"
			break
		}
	}
	return &Error{Status: status, Code: code, Message: msg, Details: res.Report()}
}

// GateReport is the JSON projection of a GateResult. It is what
// POST /policies/{id}/validate returns, and what a 409/422 body carries in details,
// so the UI can render the failing rule instead of a generic message.
type GateReport struct {
	OK                  bool                  `json:"ok"`
	Layers              []string              `json:"layers"`
	Checksum            string                `json:"checksum"`
	SemanticFingerprint string                `json:"semanticFingerprint"`
	Violations          policy.Violations     `json:"violations"`
	Warnings            policy.Violations     `json:"warnings,omitempty"`
	Matrix              semantic.MatrixReport `json:"matrix"`
}

// Report projects res into its wire form.
func (g GateResult) Report() GateReport {
	violations := g.Violations
	if violations == nil {
		violations = policy.Violations{}
	}
	return GateReport{
		OK:                  g.OK(),
		Layers:              g.Layers,
		Checksum:            g.Checksum,
		SemanticFingerprint: g.Fingerprint,
		Violations:          violations,
		Warnings:            g.Warnings,
		Matrix:              g.Matrix,
	}
}
