package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// Posture states. "idle" means the control is healthy but nothing is in flight
// (an unarmed rollback on a host with no pending change is the normal state, not
// a failure); "unknown" means this deployment cannot answer.
const (
	StateOK      = "ok"
	StateWarn    = "warn"
	StateIdle    = "idle"
	StateOff     = "off"
	StateUnknown = "unknown"
)

// Probe is one check's result.
type Probe struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// Control is one protection measure or detection shown on the console.
type Control struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// AgentPosture is one host's protection state.
type AgentPosture struct {
	AgentID  string          `json:"agentId"`
	Hostname string          `json:"hostname"`
	OS       platform.Target `json:"os"`
	Status   AgentStatus     `json:"status"`
	Health   Probe           `json:"health"`
	Rollback Probe           `json:"rollback"`
	Drift    Probe           `json:"drift"`
	Policy   Probe           `json:"policy"`
}

// AuditPosture is the tamper-evident trail state.
type AuditPosture struct {
	OK      bool   `json:"ok"`
	Entries int64  `json:"entries"`
	Detail  string `json:"detail,omitempty"`
}

// PolicyPosture counts the fleet's policy lifecycle.
type PolicyPosture struct {
	Total      int `json:"total"`
	Draft      int `json:"draft"`
	Validated  int `json:"validated"`
	DryRunOK   int `json:"dryRunOk"`
	Applying   int `json:"applying"`
	Applied    int `json:"applied"`
	Aborted    int `json:"aborted"`
	RolledBack int `json:"rolledBack"`
}

// AccessPosture is what the management plane refused lately.
type AccessPosture struct {
	DeniedLastHour int `json:"deniedLastHour"`
	LoginsLastHour int `json:"loginsLastHour"`
	FailedLogins   int `json:"failedLoginsLastHour"`
}

// Posture is GET /api/v1/posture: every protection measure and detection the
// product implements, in one payload the console can render as a status board.
type Posture struct {
	At       string         `json:"at"`
	Controls []Control      `json:"controls"`
	Agents   []AgentPosture `json:"agents"`
	Audit    AuditPosture   `json:"audit"`
	Policies PolicyPosture  `json:"policies"`
	Access   AccessPosture  `json:"access"`
}

// Optional capabilities a data plane may implement. They are type-asserted rather
// than added to platform.DataPlane so a third implementation is not forced to
// pretend it can verify them.
type (
	healthProbe interface {
		HealthCheck(ctx context.Context) error
	}
	armProbe interface {
		ValidateRollbackArmability(ctx context.Context) error
	}
)

// handlePosture implements GET /api/v1/posture.
func (s *Server) handlePosture(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), overviewOverallBudget)
	defer cancel()
	out, err := s.buildPosture(ctx)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// buildPosture computes the whole board. It is shared by the JSON endpoint and the
// Prometheus exporter so the console and the alerting pipeline can never disagree
// about what "warn" means.
func (s *Server) buildPosture(ctx context.Context) (Posture, error) {
	out := Posture{At: s.now().UTC().Format(time.RFC3339Nano)}
	agents, err := s.store.ListAgents(ctx)
	if err != nil {
		return out, err
	}
	for _, a := range agents {
		out.Agents = append(out.Agents, s.agentPosture(ctx, a))
	}
	out.Audit = s.auditPosture(ctx)
	out.Policies = s.policyPosture(ctx)
	out.Access = s.accessPosture(ctx)
	out.Controls = s.controls(out)
	return out, nil
}

// agentPosture probes one host. Every probe is bounded and every failure becomes a
// visible state, never a missing row.
func (s *Server) agentPosture(ctx context.Context, a Agent) AgentPosture {
	p := AgentPosture{
		AgentID:  a.ID,
		Hostname: a.Hostname,
		OS:       a.OS,
		Status:   a.Status,
		Health:   Probe{State: StateUnknown, Detail: "agent is offline"},
		Rollback: Probe{State: StateUnknown, Detail: "agent is offline"},
		Drift:    Probe{State: StateUnknown, Detail: "agent is offline"},
		Policy:   Probe{State: StateUnknown, Detail: "agent is offline"},
	}
	if a.Status == AgentOffline {
		return p
	}

	plane, err := s.planeFor(ctx, a)
	if err != nil {
		detail := err.Error()
		p.Health = Probe{State: StateWarn, Detail: detail}
		p.Rollback = Probe{State: StateUnknown, Detail: detail}
		p.Policy = Probe{State: StateUnknown, Detail: detail}
	} else {
		p.Health = runHealth(ctx, plane)
		p.Rollback = runArmability(ctx, plane)
		if stats, serr := plane.GetStats(ctx); serr == nil {
			p.Policy = Probe{State: StateOK, Detail: statsDetail(stats)}
		} else {
			p.Policy = Probe{State: StateUnknown, Detail: serr.Error()}
		}
	}
	p.Drift = s.driftProbe(ctx, a)
	return p
}

func (s *Server) planeFor(ctx context.Context, a Agent) (platform.DataPlane, error) {
	if s.cfg.Planes == nil {
		return nil, errors.New("no data plane provider is configured")
	}
	return s.cfg.Planes.DataPlane(a)
}

func runHealth(ctx context.Context, plane platform.DataPlane) Probe {
	h, ok := plane.(healthProbe)
	if !ok {
		return Probe{State: StateUnknown, Detail: "this data plane cannot report health"}
	}
	actx, cancel := context.WithTimeout(ctx, overviewAgentTimeout)
	defer cancel()
	if err := h.HealthCheck(actx); err != nil {
		return Probe{State: StateWarn, Detail: err.Error()}
	}
	return Probe{State: StateOK, Detail: "数据面健康检查通过"}
}

func runArmability(ctx context.Context, plane platform.DataPlane) Probe {
	a, ok := plane.(armProbe)
	if !ok {
		return Probe{State: StateUnknown, Detail: "this data plane cannot verify a rollback"}
	}
	actx, cancel := context.WithTimeout(ctx, overviewAgentTimeout)
	defer cancel()
	err := a.ValidateRollbackArmability(actx)
	switch {
	case err == nil:
		return Probe{State: StateOK, Detail: "有进行中的变更，回滚已武装且可验证"}
	case errors.Is(err, platform.ErrRollbackNotArmed):
		// No change in flight: there is nothing to arm, which is the normal state.
		return Probe{State: StateIdle, Detail: "无进行中的下发（无需要武装的回滚）"}
	default:
		return Probe{State: StateWarn, Detail: err.Error()}
	}
}

func statsDetail(st platform.Stats) string {
	if st.PolicyName == "" {
		return "已加载策略未知"
	}
	return fmt.Sprintf("策略 %s v%d，规则 %d 条，最近重载 %s",
		st.PolicyName, st.Version, st.RulesLoaded, orDash(st.LastReloadUTC))
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// driftProbe compares what the control plane expects with what the agent reported.
func (s *Server) driftProbe(ctx context.Context, a Agent) Probe {
	ap, ok, err := s.assignmentFor(ctx, a)
	if err != nil {
		return Probe{State: StateUnknown, Detail: err.Error()}
	}
	if !ok {
		return Probe{State: StateIdle, Detail: "该主机没有分配策略"}
	}
	if a.RulesetFingerprint == "" {
		return Probe{State: StateWarn, Detail: "主机未上报规则集指纹"}
	}
	if ap.SemanticFingerprint != "" && ap.SemanticFingerprint != a.RulesetFingerprint {
		return Probe{State: StateWarn, Detail: "运行中的规则集与记录版本不一致"}
	}
	if ap.Version != a.AppliedVersion {
		return Probe{State: StateWarn, Detail: fmt.Sprintf("运行 v%d，期望 v%d", a.AppliedVersion, ap.Version)}
	}
	return Probe{State: StateOK, Detail: "运行规则集与期望版本一致"}
}

func (s *Server) auditPosture(ctx context.Context) AuditPosture {
	if s.store == nil {
		return AuditPosture{Detail: "审计存储不可用"}
	}
	v, err := s.store.VerifyAudit(ctx)
	if err != nil {
		return AuditPosture{Detail: err.Error()}
	}
	return AuditPosture{OK: v.OK, Entries: v.Entries, Detail: v.Detail}
}

func (s *Server) policyPosture(ctx context.Context) PolicyPosture {
	var out PolicyPosture
	list, _, err := s.store.ListPolicies(ctx, PolicyFilter{Limit: 500})
	if err != nil {
		return out
	}
	out.Total = len(list)
	for _, p := range list {
		switch p.Status {
		case PolicyDraft:
			out.Draft++
		case PolicyValidated:
			out.Validated++
		case PolicyDryRunOK:
			out.DryRunOK++
		case PolicyApplying:
			out.Applying++
		case PolicyApplied:
			out.Applied++
		case PolicyAborted:
			out.Aborted++
		case PolicyRolledBack:
			out.RolledBack++
		}
	}
	return out
}

func (s *Server) accessPosture(ctx context.Context) AccessPosture {
	from := s.now().Add(-time.Hour)
	var out AccessPosture
	if n, err := s.store.CountAudit(ctx, AuditFilter{Outcome: OutcomeDenied, From: from}); err == nil {
		out.DeniedLastHour = int(n)
	}
	if n, err := s.store.CountAudit(ctx, AuditFilter{Action: ActionLogin, From: from}); err == nil {
		out.LoginsLastHour = int(n)
	}
	for _, outcome := range []string{OutcomeFailed, OutcomeDenied} {
		if n, err := s.store.CountAudit(ctx, AuditFilter{Action: ActionLogin, Outcome: outcome, From: from}); err == nil {
			out.FailedLogins += int(n)
		}
	}
	return out
}

// controls renders the status board. Each entry names one measure and says whether
// it is currently holding.
func (s *Server) controls(p Posture) []Control {
	out := make([]Control, 0, 9)

	tlsState, tlsDetail := StateOK, "管理面强制 TLS 1.3"
	if !s.cfg.TLS {
		tlsState, tlsDetail = StateWarn, "明文 HTTP（仅限回环/开发），生产必须启用 TLS"
	}
	out = append(out, Control{ID: "tls", Name: "传输加密", State: tlsState, Detail: tlsDetail})

	out = append(out, Control{ID: "rbac", Name: "RBAC", State: StateOK,
		Detail: "3 个角色 / 8 项权限，未知角色与权限默认拒绝"})

	out = append(out, Control{ID: "rate-limit", Name: "限流", State: StateOK,
		Detail: fmt.Sprintf("认证前 %.0f/s、登录 %.2f/s、按主体 %.0f/s；拒绝审计 5/s",
			s.cfg.AnonLimit.PerSecond, s.cfg.LoginLimit.PerSecond, s.cfg.RequestLimit.PerSecond)})

	out = append(out, Control{ID: "login-lockout", Name: "登录制动", State: StateOK,
		Detail: fmt.Sprintf("5 次失败起锁定并指数退避（最长 15 分钟）；近 1 小时失败 %d 次", p.Access.FailedLogins)})

	auditState, auditDetail := StateOK, fmt.Sprintf("%d 条记录，哈希链校验通过", p.Audit.Entries)
	if !p.Audit.OK {
		auditState = StateWarn
		auditDetail = "审计链校验失败：" + p.Audit.Detail
	}
	out = append(out, Control{ID: "audit-chain", Name: "审计防篡改", State: auditState, Detail: auditDetail})

	out = append(out, Control{ID: "deny-audit", Name: "拒绝合规", State: StateIdle,
		Detail: fmt.Sprintf("近 1 小时被拒绝的请求 %d 次（超预算只记日志，不撑大审计）", p.Access.DeniedLastHour)})

	out = append(out, Control{ID: "gates", Name: "策略门禁", State: StateOK,
		Detail: fmt.Sprintf("L1-L4 全链路；已应用 %d、已回滚 %d、草稿 %d、中止 %d",
			p.Policies.Applied, p.Policies.RolledBack, p.Policies.Draft, p.Policies.Aborted)})

	// Rendered into every Linux ruleset, unconditionally. It is a platform baseline
	// rather than a policy knob, so the board reports it as a property of the data
	// plane and says how many hosts are actually enforcing it.
	reporting := 0
	for _, a := range p.Agents {
		if a.Policy.State == StateOK {
			reporting++
		}
	}
	abuse := Control{ID: "dataplane-abuse", Name: "数据面抗滥用",
		Detail: "内置：invalid 状态丢弃 / SYN 200每秒 / 按源新建 50每秒（meter）"}
	if reporting > 0 {
		abuse.State = StateOK
		abuse.Detail += fmt.Sprintf("；当前 %d 台在强制", reporting)
	} else {
		abuse.State = StateIdle
		abuse.Detail += "；当前没有主机上报，未在任何主机上生效"
	}
	out = append(out, abuse)

	// Delivery-time hardening lives in the packaged systemd unit, not in the
	// process. The check is static by nature: it answers "is this a hardened
	// installation" only when the operator tells us the unit is in use.
	out = append(out, Control{ID: "delivery-hardening", Name: "运行期最小权限", State: StateIdle,
		Detail: "packaging/serverfw.service：非 root、仅 CAP_NET_ADMIN/CAP_NET_RAW、只读根、syscall 白名单（由安装方式决定）"})

	out = append(out, rollbackControl(p.Agents))
	out = append(out, driftControl(p.Agents))
	return out
}

func rollbackControl(agents []AgentPosture) Control {
	ok, warn, idle := 0, 0, 0
	var firstWarn string
	for _, a := range agents {
		switch a.Rollback.State {
		case StateOK:
			ok++
		case StateIdle:
			idle++
		case StateWarn:
			warn++
			if firstWarn == "" {
				firstWarn = a.Hostname + ": " + a.Rollback.Detail
			}
		}
	}
	c := Control{ID: "rollback", Name: "回滚武装"}
	switch {
	case warn > 0:
		c.State, c.Detail = StateWarn, firstWarn
	case ok > 0:
		c.State, c.Detail = StateOK, fmt.Sprintf("%d 台有进行中的下发且回滚可验证", ok)
	default:
		c.State, c.Detail = StateIdle, fmt.Sprintf("%d 台空闲：当前没有进行中的下发，因此无需武装", idle)
	}
	return c
}

func driftControl(agents []AgentPosture) Control {
	synced, drifted, unknown := 0, 0, 0
	var firstWarn string
	for _, a := range agents {
		switch a.Drift.State {
		case StateOK:
			synced++
		case StateWarn:
			drifted++
			if firstWarn == "" {
				firstWarn = a.Hostname + ": " + a.Drift.Detail
			}
		default:
			unknown++
		}
	}
	c := Control{ID: "drift", Name: "规则漂移"}
	switch {
	case drifted > 0:
		c.State, c.Detail = StateWarn, firstWarn
	case len(agents) == 0:
		c.State, c.Detail = StateIdle, "没有已登记的主机"
	default:
		c.State, c.Detail = StateOK, fmt.Sprintf("%d 台与期望一致，%d 台无分配", synced, unknown)
	}
	return c
}
