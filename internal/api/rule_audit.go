package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/crossguard/crossguard/internal/compiler"
)

// UnusedRule is one compiled rule whose counter is still zero on a host.
type UnusedRule struct {
	RuleID      string `json:"ruleId"`
	Action      string `json:"action"`
	Direction   string `json:"direction"`
	Protocol    string `json:"protocol"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Port        string `json:"port"`
	Hits        uint64 `json:"hits"`
}

// AgentRuleAudit is one host's 0-hit rule report.
type AgentRuleAudit struct {
	AgentID  string       `json:"agentId"`
	Hostname string       `json:"hostname"`
	Policy   string       `json:"policy,omitempty"`
	Version  int          `json:"version,omitempty"`
	Checked  int          `json:"checked"`
	Unused   []UnusedRule `json:"unused"`
	Error    string       `json:"error,omitempty"`
	Note     string       `json:"note,omitempty"`
}

// RuleAuditSummary is the fleet roll-up.
type RuleAuditSummary struct {
	Agents  int `json:"agents"`
	Checked int `json:"checked"`
	Unused  int `json:"unused"`
}

// RuleAuditReport is GET /api/v1/rules/audit.
type RuleAuditReport struct {
	At      string           `json:"at"`
	Agents  []AgentRuleAudit `json:"agents"`
	Summary RuleAuditSummary `json:"summary"`
	Note    string           `json:"note,omitempty"`
}

// handleRuleAudit implements GET /api/v1/rules/audit.
//
// Checklist item 5 asks for a monthly audit that removes 0-hit rules. The kernel
// already keeps a counter per rendered rule, so the honest source is the live
// sample, not a guess. A host that does not report counters is reported as
// "unknown", never as "every rule is unused".
func (s *Server) handleRuleAudit(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), overviewOverallBudget)
	defer cancel()

	out := RuleAuditReport{At: s.now().UTC().Format(time.RFC3339Nano), Agents: []AgentRuleAudit{}}
	if s.cfg.Traffic == nil {
		out.Note = "本部署未配置流量采样器：无法回答 0 命中规则，未把它当作“全部命中”"
		writeJSON(w, http.StatusOK, out)
		return
	}
	agents, err := s.store.ListAgents(ctx)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(agents) == 0 {
		out.Note = "没有已登记的主机"
		writeJSON(w, http.StatusOK, out)
		return
	}
	for _, a := range agents {
		row := AgentRuleAudit{AgentID: a.ID, Hostname: a.Hostname, Unused: []UnusedRule{}}
		out.Summary.Agents++
		if a.Status == AgentOffline {
			row.Error = "agent is offline"
			out.Agents = append(out.Agents, row)
			continue
		}
		ap, ok, aerr := s.assignmentFor(ctx, a)
		if aerr != nil {
			row.Error = aerr.Error()
			out.Agents = append(out.Agents, row)
			continue
		}
		if !ok {
			row.Note = "该主机没有分配策略"
			out.Agents = append(out.Agents, row)
			continue
		}
		row.Policy, row.Version = ap.PolicyID, ap.Version
		v, verr := s.store.PolicyVersion(ctx, ap.PolicyID, ap.Version)
		if verr != nil {
			row.Error = fmt.Sprintf("读取策略版本 v%d 失败: %v", ap.Version, verr)
			out.Agents = append(out.Agents, row)
			continue
		}
		pol, derr := decodePolicyDocument([]byte(v.Document))
		if derr != nil {
			row.Error = fmt.Sprintf("策略版本 v%d 无法解析: %v", ap.Version, derr)
			out.Agents = append(out.Agents, row)
			continue
		}
		cp, cerr := compiler.Compile(a.OS, pol)
		if cerr != nil {
			row.Error = fmt.Sprintf("编译失败: %v", cerr)
			out.Agents = append(out.Agents, row)
			continue
		}
		actx, acancel := context.WithTimeout(ctx, overviewAgentTimeout)
		sample, terr := s.cfg.Traffic.Traffic(actx, a)
		acancel()
		if terr != nil {
			row.Error = terr.Error()
			out.Agents = append(out.Agents, row)
			continue
		}
		if len(sample.Rules) == 0 {
			row.Note = "该主机未上报规则计数（nft JSON 导出不可用），不能判定 0 命中"
			out.Agents = append(out.Agents, row)
			continue
		}
		hits := make(map[string]uint64, len(sample.Rules))
		for _, rr := range sample.Rules {
			hits[rr.RuleID] = rr.Packets
		}
		for _, rule := range cp.Rules {
			row.Checked++
			if hits[rule.ID] > 0 {
				continue
			}
			row.Unused = append(row.Unused, UnusedRule{
				RuleID: rule.ID, Action: rule.Action, Direction: rule.Direction,
				Protocol: rule.Protocol, Source: rule.Source, Destination: rule.Destination,
				Port: compiledPort(rule.PortAny, rule.PortMin, rule.PortMax), Hits: 0,
			})
		}
		sort.SliceStable(row.Unused, func(i, j int) bool { return row.Unused[i].RuleID < row.Unused[j].RuleID })
		out.Summary.Checked += row.Checked
		out.Summary.Unused += len(row.Unused)
		out.Agents = append(out.Agents, row)
	}
	writeJSON(w, http.StatusOK, out)
}

func compiledPort(anyPort bool, min, max int) string {
	if anyPort {
		return "any"
	}
	if min == max {
		return fmt.Sprintf("%d", min)
	}
	return fmt.Sprintf("%d-%d", min, max)
}
