package semantic

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// Fixture is the shared, language-independent semantic contract. The same file
// is consumed by both platform models in CI; any divergence in verdicts is a
// build failure (AI_CONTEXT.md 13.1.1).
type Fixture struct {
	FixtureVersion   string            `json:"fixtureVersion"`
	Description      string            `json:"description"`
	Cases            []Case            `json:"cases"`
	RejectedCases    []RejectedCase    `json:"rejectedCases"`
	KnownDivergences []KnownDivergence `json:"knownDivergences"`
}

// Case is a valid policy plus packets with their expected verdict.
type Case struct {
	ID        string        `json:"id"`
	Rationale string        `json:"rationale"`
	Policy    policy.Policy `json:"policy"`
	Packets   []CasePacket  `json:"packets"`
}

// CasePacket pairs a packet with the contract verdict.
type CasePacket struct {
	Packet
	Expect Expect `json:"expect"`
}

// Expect is the contract verdict for a packet.
type Expect struct {
	Action string `json:"action"`
	RuleID string `json:"ruleId"`
}

// RejectedCase documents a policy that must be refused at compile time for a
// given target. This is how "the platforms would disagree" is converted into a
// deterministic, testable rejection instead of a runtime surprise.
type RejectedCase struct {
	ID          string        `json:"id"`
	Rationale   string        `json:"rationale"`
	Target      string        `json:"target"` // linux | windows | both
	Policy      policy.Policy `json:"policy"`
	ExpectCodes []policy.Code `json:"expectCodes"`
}

// KnownDivergence is an explicitly accepted platform difference. It must carry
// a tracking reference; unexplained differences always fail CI.
type KnownDivergence struct {
	CaseID   string `json:"caseId"`
	PacketID string `json:"packetId"`
	Linux    string `json:"linuxVerdict"`
	Windows  string `json:"windowsVerdict"`
	Tracking string `json:"tracking"`
	Reason   string `json:"reason"`
}

// Divergence records a packet on which the two platform models disagree.
type Divergence struct {
	CaseID   string  `json:"caseId"`
	PacketID string  `json:"packetId"`
	Linux    Verdict `json:"linux"`
	Windows  Verdict `json:"windows"`
}

// CompileFunc compiles a policy for one target; it must be the production
// compiler so the contract exercises real compilation, not a test double.
type CompileFunc func(target platform.Target, p policy.Policy) (platform.CompiledPolicy, error)

// Report is the machine-readable outcome of a contract run.
type Report struct {
	Cases               int               `json:"cases"`
	Packets             int               `json:"packets"`
	RejectedChecked     int               `json:"rejectedChecked"`
	Divergences         []Divergence      `json:"divergences"`
	Unexplained         []Divergence      `json:"unexplained"`
	FingerprintMismatch []string          `json:"fingerprintMismatch"`
	ExpectationFailures []string          `json:"expectationFailures"`
	Failures            []string          `json:"failures"`
	FingerprintsByCase  map[string]string `json:"fingerprintsByCase"`
}

// OK reports whether the contract passed.
func (r Report) OK() bool {
	return len(r.Unexplained) == 0 && len(r.FingerprintMismatch) == 0 &&
		len(r.ExpectationFailures) == 0 && len(r.Failures) == 0
}

// Load reads a fixture from disk.
func Load(path string) (Fixture, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Fixture{}, fmt.Errorf("read fixture %s: %w", path, err)
	}
	var f Fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		return Fixture{}, fmt.Errorf("parse fixture %s: %w", path, err)
	}
	if err := f.validate(); err != nil {
		return Fixture{}, fmt.Errorf("fixture %s: %w", path, err)
	}
	return f, nil
}

var errEmptyFixture = errors.New("fixture declares no cases")

func (f Fixture) validate() error {
	if len(f.Cases) == 0 && len(f.RejectedCases) == 0 {
		return errEmptyFixture
	}
	seen := map[string]bool{}
	for _, c := range f.Cases {
		// Whitespace is not an identifier. Trim before the emptiness check so a
		// fixture with "id":" " cannot pass Load and then fail Compare/Matrix,
		// which is exactly the split the fuzz invariant forbids.
		if strings.TrimSpace(c.ID) == "" {
			return errors.New("case without id")
		}
		if seen[c.ID] {
			return fmt.Errorf("duplicate case id %q", c.ID)
		}
		seen[c.ID] = true
		for _, kd := range f.KnownDivergences {
			if kd.CaseID == c.ID && kd.Tracking == "" {
				return fmt.Errorf("known divergence %s/%s has no tracking reference", kd.CaseID, kd.PacketID)
			}
		}
	}
	return nil
}
