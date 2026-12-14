package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/crossguard/crossguard/internal/compliance"
	"github.com/crossguard/crossguard/internal/platform"
)

// opsSummaryReport is the single snapshot the operations dashboard needs for its
// headline row, alerts and counters. The heavy detail pages (exposure, baseline,
// rules audit) stay separate and are fetched on demand.
type opsSummaryReport struct {
	At         string            `json:"at"`
	Fleet      opsFleet          `json:"fleet"`
	Security   opsSecurity       `json:"security"`
	Hardening  opsHardening      `json:"hardening"`
	Audit      opsAudit          `json:"audit"`
	Policies   opsPolicies       `json:"policies"`
	Protection protectionSummary `json:"protection"`
	Alerts     []opsAlert        `json:"alerts"`
}

type opsFleet struct {
	Agents  int `json:"agents"`
	Online  int `json:"online"`
	Applied int `json:"applied"`
	Linux   int `json:"linux"`
	Windows int `json:"windows"`
}

type opsSecurity struct {
	Score        int            `json:"score"`
	Grade        string         `json:"grade"`
	Configured   bool           `json:"configured"`
	Baseline     map[string]int `json:"baseline"`
	Findings     int            `json:"findings"`
	HighFindings int            `json:"highFindings"`
	Services     int            `json:"services"`
	AnySource    int            `json:"anySource"`
}

type opsHardening struct {
	Enabled    int                 `json:"enabled"`
	Total      int                 `json:"total"`
	Disabled   []string            `json:"disabled"`
	BruteForce bool                `json:"bruteForce"`
	Profile    opsHardeningProfile `json:"profile"`
}

// opsHardeningProfile is the read-only protection profile. It is safe to expose
// to the viewer role: it contains budgets, not credentials. The mutating route
// stays admin-only.
type opsHardeningProfile struct {
	InvalidDrop        bool  `json:"invalidDrop"`
	SynRate            int   `json:"synRatePerSecond"`
	SynBurst           int   `json:"synBurst"`
	SourceRate         int   `json:"sourceRatePerSecond"`
	SourceBurst        int   `json:"sourceBurst"`
	SourceMaxConns     int   `json:"sourceMaxConns"`
	IcmpRate           int   `json:"icmpRatePerSecond"`
	IcmpBurst          int   `json:"icmpBurst"`
	UDPRate            int   `json:"udpRatePerSecond"`
	UDPBurst           int   `json:"udpBurst"`
	HTTPRate           int   `json:"httpRatePerSecond"`
	HTTPBurst          int   `json:"httpBurst"`
	MalformedDrop      bool  `json:"malformedDrop"`
	BruteForceEnabled  bool  `json:"bruteForceEnabled"`
	BruteForcePorts    []int `json:"bruteForcePorts,omitempty"`
	BruteForceAttempts int   `json:"bruteForceAttemptsPerMinute,omitempty"`
	BruteForceBan      int   `json:"bruteForceBanSeconds,omitempty"`
}

type opsAudit struct {
	OK      bool  `json:"ok"`
	Entries int64 `json:"entries"`
}

type opsPolicies struct {
	Draft      int `json:"draft"`
	Validated  int `json:"validated"`
	DryRunOK   int `json:"dryRunOk"`
	Applied    int `json:"applied"`
	Aborted    int `json:"aborted"`
	RolledBack int `json:"rolledBack"`
}

type opsAlert struct {
	Severity string `json:"severity"` // critical | warn | info
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Source   string `json:"source,omitempty"`
}

// handleOpsSummary implements GET /api/v1/ops/summary.
//
// It exists so the dashboard does not rebuild the security score and the alert
// list in JavaScript from six endpoints on every poll. The server owns the
// definition; the browser only renders it.
func (s *Server) handleOpsSummary(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), overviewOverallBudget)
	defer cancel()

	baseline, err := s.buildBaselineReport(ctx)
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	exposure, err := s.buildExposureReport(ctx)
	if err != nil {
		writeError(w, err)
		return
	}
	h, err := s.store.Hardening(ctx)
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	audit, err := s.store.VerifyAudit(ctx)
	if err != nil {
		audit = AuditVerify{Detail: err.Error()}
	}
	agents, err := s.store.ListAgents(ctx)
	if err != nil {
		writeError(w, err)
		return
	}
	policies, _, err := s.store.ListPolicies(ctx, PolicyFilter{Limit: 500})
	if err != nil {
		writeError(w, err)
		return
	}
	vers, err := s.store.ListVerifications(ctx, "")
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	protectionModules := buildProtectionModules(baseline.Items, vers, s.now())

	out := opsSummaryReport{
		Protection: summarizeProtection(protectionModules),
		At:         s.now().UTC().Format(time.RFC3339Nano),
		Audit:      opsAudit{OK: audit.OK, Entries: audit.Entries},
		Hardening: opsHardening{
			Enabled:    9 - len(h.Disabled()),
			Total:      9,
			Disabled:   h.Disabled(),
			BruteForce: h.BruteForce.Enabled,
			Profile: opsHardeningProfile{
				InvalidDrop:        h.InvalidDrop,
				SynRate:            h.SynRate,
				SynBurst:           h.SynBurst,
				SourceRate:         h.SourceRate,
				SourceBurst:        h.SourceBurst,
				SourceMaxConns:     h.SourceMaxConns,
				IcmpRate:           h.IcmpRate,
				IcmpBurst:          h.IcmpBurst,
				UDPRate:            h.UDPRate,
				UDPBurst:           h.UDPBurst,
				HTTPRate:           h.HTTPRate,
				HTTPBurst:          h.HTTPBurst,
				MalformedDrop:      h.MalformedDrop,
				BruteForceEnabled:  h.BruteForce.Enabled,
				BruteForcePorts:    append([]int(nil), h.BruteForce.Ports...),
				BruteForceAttempts: h.BruteForce.AttemptsPerMinute,
				BruteForceBan:      h.BruteForce.BanSeconds,
			},
		},
		Security: opsSecurity{
			Baseline:     baseline.Summary,
			Findings:     len(baseline.Findings),
			HighFindings: countSeverity(baseline.Findings, "high"),
			Services:     exposure.Summary.Services,
			AnySource:    exposure.Summary.AnySource,
		},
	}

	for _, a := range agents {
		out.Fleet.Agents++
		if a.Status == AgentOnline {
			out.Fleet.Online++
		}
		if a.AppliedVersion > 0 {
			out.Fleet.Applied++
		}
		if a.OS == platform.TargetWindows {
			out.Fleet.Windows++
		} else if a.OS == platform.TargetLinux {
			out.Fleet.Linux++
		}
	}
	for _, p := range policies {
		switch p.Status {
		case PolicyDraft:
			out.Policies.Draft++
		case PolicyValidated:
			out.Policies.Validated++
		case PolicyDryRunOK:
			out.Policies.DryRunOK++
		case PolicyApplied:
			out.Policies.Applied++
		case PolicyAborted:
			out.Policies.Aborted++
		case PolicyRolledBack:
			out.Policies.RolledBack++
		}
	}
	out.Security.Configured = out.Policies.Applied > 0
	out.Security.Score, out.Security.Grade = securityScore(out.Security, out.Policies.Applied > 0)
	out.Alerts = buildOpsAlerts(baseline, exposure, h, audit, agents, out.Security.Configured)
	writeJSON(w, http.StatusOK, out)
}

// countSeverity counts findings at one severity.
func countSeverity(findings []compliance.Finding, severity string) int {
	n := 0
	for _, f := range findings {
		if f.Severity == severity {
			n++
		}
	}
	return n
}

// securityScore is deliberately simple and documented: assessed baseline items
// (enforced/partial/off) are the denominator, external and unknown items do not
// punish or inflate the score, and every high policy finding costs five points.
// An environment with no applied policy is "not configured", not "100".
func securityScore(sec opsSecurity, configured bool) (int, string) {
	if !configured {
		return 0, "未配置"
	}
	enforced := sec.Baseline["enforced"]
	partial := sec.Baseline["partial"]
	off := sec.Baseline["off"]
	assessed := enforced + partial + off
	score := 0
	if assessed > 0 {
		score = (100*enforced + assessed/2) / assessed
	}
	score -= 5 * sec.HighFindings
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	grade := "D"
	switch {
	case score >= 90:
		grade = "A"
	case score >= 75:
		grade = "B"
	case score >= 60:
		grade = "C"
	}
	return score, grade
}

// buildOpsAlerts turns the raw state into a short, ordered list. Critical first;
// the list is capped so the dashboard headline does not become a wall of noise.
func buildOpsAlerts(baseline baselineReport, exposure ExposureReport, h Hardening, audit AuditVerify, agents []Agent, configured bool) []opsAlert {
	var out []opsAlert
	add := func(sev, title, detail, source string) {
		out = append(out, opsAlert{Severity: sev, Title: title, Detail: detail, Source: source})
	}
	if !audit.OK {
		add("critical", "审计链校验失败", audit.Detail, "audit")
	}
	if !configured {
		add("warn", "尚未应用策略", "基线中的暴露面条目为 unknown；主机目前没有生效的服务器策略", "policy")
	}
	for _, it := range baseline.Items {
		if it.Status == "off" {
			add("critical", "基线未开启："+it.Name, it.Evidence, "baseline")
		}
	}
	for _, f := range baseline.Findings {
		if f.Severity == "high" {
			add("critical", "高危策略发现："+firstNonEmpty(f.RuleID, f.Policy, f.Code), f.Message, "policy")
		}
	}
	if exposure.Summary.AnySource > 0 {
		add("warn", "服务对任意来源开放", fmt.Sprintf("%d 个服务 allowFrom=any", exposure.Summary.AnySource), "exposure")
	}
	for _, name := range h.Disabled() {
		add("warn", "防护已关闭："+name, "在 /api/v1/hardening 中重新开启；关闭决策已写入审计", "hardening")
	}
	for _, a := range agents {
		if a.Status == AgentOffline {
			add("warn", "主机离线："+a.Hostname, "心跳过期；无法证明该主机当前规则集", "agent")
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		rank := func(s string) int {
			switch s {
			case "critical":
				return 0
			case "warn":
				return 1
			default:
				return 2
			}
		}
		return rank(out[i].Severity) < rank(out[j].Severity)
	})
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return "—"
}
