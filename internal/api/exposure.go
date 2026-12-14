package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ExposedService is one catalog entry as the console shows it: what it is, what
// it listens on, and who may reach it.
type ExposedService struct {
	Name      string   `json:"name"`
	Protocol  string   `json:"protocol"`
	Port      string   `json:"port"`
	AllowFrom []string `json:"allowFrom"`
	Log       bool     `json:"log"`
}

// AgentExposure is one host's applied service catalog.
type AgentExposure struct {
	AgentID  string           `json:"agentId"`
	Hostname string           `json:"hostname"`
	OS       string           `json:"os"`
	Policy   string           `json:"policy,omitempty"`
	Name     string           `json:"policyName,omitempty"`
	Version  int              `json:"version,omitempty"`
	Services []ExposedService `json:"services"`
	// Error is set when the assignment exists but its document could not be read.
	// A missing catalog is reported, never rendered as "no exposure".
	Error string `json:"error,omitempty"`
	Note  string `json:"note,omitempty"`
}

// ExposureSummary is the fleet roll-up the console headline uses.
type ExposureSummary struct {
	Agents    int `json:"agents"`
	Services  int `json:"services"`
	AnySource int `json:"anySource"`
}

// ExposureReport is GET /api/v1/exposure: the service exposure surface of every
// host that has an applied policy.
type ExposureReport struct {
	At      string          `json:"at"`
	Agents  []AgentExposure `json:"agents"`
	Summary ExposureSummary `json:"summary"`
	Note    string          `json:"note,omitempty"`
}

// handleExposure implements GET /api/v1/exposure.
//
// ADR-0006 makes "which services does this server expose, and to whom" the first
// question an operator asks, so it gets a first-class endpoint rather than a
// client-side interpretation of the policy list. The source of truth is the
// version assignment that actually confirmed on the host, not the policy head:
// a draft must not appear as exposure.
func (s *Server) handleExposure(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), overviewOverallBudget)
	defer cancel()
	out, err := s.buildExposureReport(ctx)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// buildExposureReport is shared by the exposure page and the ops summary.
func (s *Server) buildExposureReport(ctx context.Context) (ExposureReport, error) {
	out := ExposureReport{At: s.now().UTC().Format(time.RFC3339Nano), Agents: []AgentExposure{}}
	agents, err := s.store.ListAgents(ctx)
	if err != nil {
		return out, err
	}
	if len(agents) == 0 {
		out.Note = "没有已登记的主机；服务暴露面来自主机上已确认的策略版本"
		return out, nil
	}
	for _, a := range agents {
		out.Agents = append(out.Agents, s.agentExposure(ctx, a))
	}
	for _, row := range out.Agents {
		if len(row.Services) == 0 {
			continue
		}
		out.Summary.Agents++
		for _, svc := range row.Services {
			out.Summary.Services++
			for _, src := range svc.AllowFrom {
				if src == "0.0.0.0/0" || src == "any" {
					out.Summary.AnySource++
					break
				}
			}
		}
	}
	return out, nil
}

// agentExposure reads the applied assignment of one host and projects its
// service catalog. Every failure becomes a row with an error, because an empty
// list would read as "this host exposes nothing" - the opposite of unknown.
func (s *Server) agentExposure(ctx context.Context, a Agent) AgentExposure {
	row := AgentExposure{AgentID: a.ID, Hostname: a.Hostname, OS: string(a.OS), Services: []ExposedService{}}
	assignments, err := s.store.ListAgentPolicies(ctx, a.ID)
	if err != nil {
		row.Error = err.Error()
		return row
	}
	var chosen *AgentPolicy
	for i := range assignments {
		ap := assignments[i]
		if ap.Status != AssignmentApplied {
			continue
		}
		if chosen == nil || ap.UpdatedAt.After(chosen.UpdatedAt) {
			chosen = &assignments[i]
		}
	}
	if chosen == nil {
		row.Note = "该主机没有已确认的策略版本"
		return row
	}
	row.Policy, row.Version = chosen.PolicyID, chosen.Version
	pol, err := s.store.PolicyByID(ctx, chosen.PolicyID)
	if err != nil {
		row.Error = err.Error()
		return row
	}
	row.Name = pol.Name
	v, err := s.store.PolicyVersion(ctx, chosen.PolicyID, chosen.Version)
	if err != nil {
		row.Error = fmt.Sprintf("读取策略版本 v%d 失败: %v", chosen.Version, err)
		return row
	}
	p, err := decodePolicyDocument([]byte(v.Document))
	if err != nil {
		row.Error = fmt.Sprintf("策略版本 v%d 无法解析: %v", chosen.Version, err)
		return row
	}
	row.Name = p.Metadata.Name
	for _, svc := range p.Spec.Services {
		sources := make([]string, 0, len(svc.AllowFrom))
		for _, raw := range svc.AllowFrom {
			if src := strings.TrimSpace(raw); src != "" {
				sources = append(sources, src)
			}
		}
		row.Services = append(row.Services, ExposedService{
			Name:      svc.Name,
			Protocol:  string(svc.Protocol),
			Port:      strings.TrimSpace(svc.Port),
			AllowFrom: sources,
			Log:       svc.Log,
		})
	}
	if len(row.Services) == 0 {
		row.Note = "该策略未使用服务目录（仅有裸规则）"
	}
	return row
}
