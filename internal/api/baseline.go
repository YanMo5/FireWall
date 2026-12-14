package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/crossguard/crossguard/internal/compliance"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// baselineReport is GET /api/v1/baseline: the 23-item checklist board plus the
// policy findings behind it.
type baselineReport struct {
	At       string               `json:"at"`
	Items    []compliance.Item    `json:"items"`
	Summary  map[string]int       `json:"summary"`
	Findings []compliance.Finding `json:"findings"`
	Note     string               `json:"note,omitempty"`
}

// handleBaseline implements GET /api/v1/baseline.
func (s *Server) handleBaseline(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), overviewOverallBudget)
	defer cancel()
	out, err := s.buildBaselineReport(ctx)
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// buildBaselineReport is shared by the baseline page and the ops summary. It is
// derived from state the server already owns (applied documents, hardening
// profile, audit chain, TLS/mTLS wiring), never from a static claim list. An item
// this deployment cannot answer is "unknown", and an item that belongs to another
// product is "external" - not "enforced".
func (s *Server) buildBaselineReport(ctx context.Context) (baselineReport, error) {
	h, err := s.store.Hardening(ctx)
	if err != nil {
		return baselineReport{}, err
	}
	audit, err := s.store.VerifyAudit(ctx)
	if err != nil {
		audit = AuditVerify{Detail: err.Error()}
	}
	applied, _, err := s.store.ListPolicies(ctx, PolicyFilter{Status: PolicyApplied, Limit: 500})
	if err != nil {
		return baselineReport{}, err
	}
	docs := make([]policy.Policy, 0, len(applied))
	for _, p := range applied {
		pol, derr := decodePolicyDocument([]byte(p.Document))
		if derr != nil {
			continue // an applied row that no longer decodes is a separate integrity fault
		}
		docs = append(docs, pol)
	}
	agents, err := s.store.ListAgents(ctx)
	if err != nil {
		return baselineReport{}, err
	}
	windowsAgents := 0
	for _, a := range agents {
		if a.OS == platform.TargetWindows {
			windowsAgents++
		}
	}
	items := compliance.Evaluate(compliance.Facts{
		TLS:          s.cfg.TLS,
		MTLS:         s.cfg.MTLS,
		MFA:          s.cfg.MFA != nil,
		AuditOK:      audit.OK,
		AuditEntries: audit.Entries,
		Syslog:       s.cfg.AuditExporter != nil,
		Protection: compliance.Protection{
			InvalidDrop:    h.InvalidDrop,
			SynRate:        h.SynRate,
			SourceRate:     h.SourceRate,
			SourceMaxConns: h.SourceMaxConns,
			IcmpRate:       h.IcmpRate,
			UDPRate:        h.UDPRate,
			HTTPRate:       h.HTTPRate,
			MalformedDrop:  h.MalformedDrop,
			BruteForce:     h.BruteForce.Enabled,
		},
		Policies: docs,
	})
	out := baselineReport{
		At:       s.now().UTC().Format(time.RFC3339Nano),
		Items:    items,
		Summary:  compliance.Summary(items),
		Findings: compliance.AuditPolicies(docs),
	}
	if windowsAgents > 0 {
		out.Note = fmt.Sprintf("其中 %d 台 Windows 主机：暴破封禁/洪泛/畸形包等主机保护目前只在 Linux nftables 数据面生效；"+
			"Windows 用户态 WFP 后端只做 allow/block 过滤（无每规则计数与动态封禁）", windowsAgents)
	}
	if len(docs) == 0 {
		if out.Note != "" {
			out.Note += "；"
		}
		out.Note += "没有已应用（applied）的策略：基线中的暴露面条目显示为 unknown，而不是通过"
	}
	return out, nil
}
