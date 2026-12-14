package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// metricsState maps a posture state onto a Prometheus-friendly number.
//
//	1 = ok, 0 = warn/off (a control that is not holding), 2 = idle (healthy but
//	nothing to protect right now). A separate "warn" gauge is exported so an alert
//	rule does not have to encode the mapping.
func metricsState(state string) float64 {
	switch state {
	case StateOK:
		return 1
	case StateIdle:
		return 2
	default:
		return 0
	}
}

func boolGauge(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// escapeLabel applies the Prometheus text-format escaping rules.
func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "\n", "\\n")
	return s
}

func writeSeries(b *strings.Builder, name, help, typ string, value float64, labels ...[2]string) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s %s\n", name, typ)
	if len(labels) == 0 {
		fmt.Fprintf(b, "%s %s\n", name, strconv.FormatFloat(value, 'f', -1, 64))
		return
	}
	parts := make([]string, 0, len(labels))
	for _, kv := range labels {
		parts = append(parts, kv[0]+"=\""+escapeLabel(kv[1])+"\"")
	}
	fmt.Fprintf(b, "%s{%s} %s\n", name, strings.Join(parts, ","), strconv.FormatFloat(value, 'f', -1, 64))
}

// handleMetrics implements GET /api/v1/metrics in the Prometheus text format.
//
// It is behind the same RBAC and rate limiting as the JSON API: an unauthenticated
// metrics port is an information leak (host counts, policy names, refusal rates).
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), overviewOverallBudget)
	defer cancel()
	p, err := s.buildPosture(ctx)
	if err != nil {
		writeError(w, internalErr(err))
		return
	}

	var b strings.Builder
	b.WriteString("# CrossGuard management-plane metrics\n")

	// One family per control, plus the raw state for dashboards.
	b.WriteString("# HELP crossguard_posture_control_state Control state: 1 ok, 0 warn/off, 2 idle.\n")
	b.WriteString("# TYPE crossguard_posture_control_state gauge\n")
	controls := append([]Control(nil), p.Controls...)
	sort.Slice(controls, func(i, j int) bool { return controls[i].ID < controls[j].ID })
	for _, c := range controls {
		fmt.Fprintf(&b, "crossguard_posture_control_state{id=%q,name=%q} %s\n",
			escapeLabel(c.ID), escapeLabel(c.Name), strconv.FormatFloat(metricsState(c.State), 'f', -1, 64))
	}
	b.WriteString("# HELP crossguard_posture_control_warn 1 when the control is not holding.\n")
	b.WriteString("# TYPE crossguard_posture_control_warn gauge\n")
	for _, c := range controls {
		fmt.Fprintf(&b, "crossguard_posture_control_warn{id=%q} %s\n",
			escapeLabel(c.ID), strconv.FormatFloat(boolGauge(c.State == StateWarn || c.State == StateOff), 'f', -1, 64))
	}

	writeSeries(&b, "crossguard_audit_entries_total", "Rows in the tamper-evident audit chain.", "gauge",
		float64(p.Audit.Entries))
	writeSeries(&b, "crossguard_audit_chain_ok", "1 when the audit chain verifies end to end.", "gauge",
		boolGauge(p.Audit.OK))
	writeSeries(&b, "crossguard_access_denied_last_hour", "Requests refused in the last hour.", "gauge",
		float64(p.Access.DeniedLastHour))
	writeSeries(&b, "crossguard_access_failed_logins_last_hour", "Failed sign-ins in the last hour.", "gauge",
		float64(p.Access.FailedLogins))
	writeSeries(&b, "crossguard_access_logins_last_hour", "Sign-in attempts in the last hour.", "gauge",
		float64(p.Access.LoginsLastHour))
	if s.cfg.LogDropped != nil {
		writeSeries(&b, "crossguard_logs_dropped_total", "Data-plane log rows dropped by the consumer.", "counter",
			float64(s.cfg.LogDropped()))
	}

	b.WriteString("# HELP crossguard_policies Policies by lifecycle state.\n")
	b.WriteString("# TYPE crossguard_policies gauge\n")
	for _, kv := range [][2]string{
		{"draft", strconv.Itoa(p.Policies.Draft)},
		{"validated", strconv.Itoa(p.Policies.Validated)},
		{"dry_run_ok", strconv.Itoa(p.Policies.DryRunOK)},
		{"applying", strconv.Itoa(p.Policies.Applying)},
		{"applied", strconv.Itoa(p.Policies.Applied)},
		{"aborted", strconv.Itoa(p.Policies.Aborted)},
		{"rolled_back", strconv.Itoa(p.Policies.RolledBack)},
	} {
		fmt.Fprintf(&b, "crossguard_policies{status=%q} %s\n", kv[0], kv[1])
	}

	b.WriteString("# HELP crossguard_agent_probe Per-agent protection probe: 1 ok, 0 warn, 2 idle, -1 unknown.\n")
	b.WriteString("# TYPE crossguard_agent_probe gauge\n")
	agents := append([]AgentPosture(nil), p.Agents...)
	sort.Slice(agents, func(i, j int) bool { return agents[i].AgentID < agents[j].AgentID })
	for _, a := range agents {
		for _, kv := range []struct {
			name string
			pr   Probe
		}{
			{"health", a.Health}, {"rollback", a.Rollback}, {"drift", a.Drift}, {"policy", a.Policy},
		} {
			v := metricsState(kv.pr.State)
			if kv.pr.State == StateUnknown {
				v = -1
			}
			fmt.Fprintf(&b, "crossguard_agent_probe{agent=%q,hostname=%q,probe=%q} %s\n",
				escapeLabel(a.AgentID), escapeLabel(a.Hostname), kv.name, strconv.FormatFloat(v, 'f', -1, 64))
		}
	}
	writeSeries(&b, "crossguard_agents_total", "Enrolled agents.", "gauge", float64(len(p.Agents)))
	writeSeries(&b, "crossguard_build_info", "Always 1; carry version labels.", "gauge", 1,
		[2]string{"component", "management"}, [2]string{"metrics", "1"})

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
}

// handleHealthz answers liveness: the process is up and serving. It deliberately
// touches nothing that can be slow or down.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte("ok\n"))
}

// handleReadyz answers readiness: storage is readable and the audit chain verifies.
// It returns 503 with a reason so a probe (and the console) can say why.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if _, err := s.store.ListAgents(ctx); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "unready: store: %v\n", err)
		return
	}
	v, err := s.store.VerifyAudit(ctx)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "unready: audit: %v\n", err)
		return
	}
	if !v.OK {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "unready: audit chain: %s\n", v.Detail)
		return
	}
	_, _ = fmt.Fprintf(w, "ready: audit %d entries\n", v.Entries)
}
