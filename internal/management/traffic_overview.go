package management

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// Aggregate limits. The dashboard polls this endpoint, so worst-case latency must
// be bounded even when an agent is wedged: one slow host cannot hold the whole
// screen.
const (
	overviewConcurrency   = 4
	overviewAgentTimeout  = 2 * time.Second
	overviewOverallBudget = 5 * time.Second
)

// AgentTrafficRow is one agent's contribution to the fleet view.
type AgentTrafficRow struct {
	AgentID  string          `json:"agentId"`
	Hostname string          `json:"hostname"`
	OS       platform.Target `json:"os"`
	Status   AgentStatus     `json:"status"`
	// Traffic is nil when the agent could not answer; Error says why. A missing
	// sample is reported as missing, never as zeroes that look like an idle host.
	Traffic *platform.Traffic `json:"traffic,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// FleetTraffic is the roll-up the big screen shows on top.
type FleetTraffic struct {
	Agents    int `json:"agents"`
	Reporting int `json:"reporting"`
	// Dropped counts agents that were asked and failed, so "reporting 3 of 5"
	// cannot be mistaken for "the other two are idle".
	Dropped int `json:"dropped"`

	RxBytesPerSecond   float64 `json:"rxBytesPerSecond"`
	TxBytesPerSecond   float64 `json:"txBytesPerSecond"`
	RxPacketsPerSecond float64 `json:"rxPacketsPerSecond"`
	TxPacketsPerSecond float64 `json:"txPacketsPerSecond"`

	RxBytes        uint64 `json:"rxBytes"`
	TxBytes        uint64 `json:"txBytes"`
	AllowedPackets uint64 `json:"allowedPackets"`
	DeniedPackets  uint64 `json:"deniedPackets"`
}

// TrafficOverview is GET /api/v1/traffic: one screen, every agent.
type TrafficOverview struct {
	At     string            `json:"at"`
	Agents []AgentTrafficRow `json:"agents"`
	Fleet  FleetTraffic      `json:"fleet"`
	// Note explains why the list is short (no transport, no sampler), so the UI
	// does not have to reinterpret an empty body.
	Note string `json:"note,omitempty"`
}

// handleTrafficOverview implements GET /api/v1/traffic.
//
// It fans out to the same sampler the per-agent endpoint uses, four hosts at a
// time, with a per-agent timeout and an overall budget. A failing agent becomes a
// row with an error, not a failed request: the screen must keep showing the hosts
// that are still answering.
func (s *Server) handleTrafficOverview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), overviewOverallBudget)
	defer cancel()

	if s.cfg.Traffic == nil {
		writeError(w, unavailable(CodeNotConfigured,
			"traffic monitoring is not configured in this deployment"))
		return
	}
	agents, err := s.store.ListAgents(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}

	out := TrafficOverview{
		At:     s.now().UTC().Format(time.RFC3339Nano),
		Agents: make([]AgentTrafficRow, len(agents)),
		Fleet:  FleetTraffic{Agents: len(agents)},
	}
	if len(agents) == 0 {
		out.Note = "no agent is enrolled; the dashboard has nothing to sample"
	}

	sem := make(chan struct{}, overviewConcurrency)
	var wg sync.WaitGroup
	for i, a := range agents {
		row := &out.Agents[i]
		row.AgentID, row.Hostname, row.OS, row.Status = a.ID, a.Hostname, a.OS, a.Status
		if a.Status == AgentOffline {
			row.Error = "agent is offline"
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(a Agent, row *AgentTrafficRow) {
			defer wg.Done()
			defer func() { <-sem }()
			actx, acancel := context.WithTimeout(ctx, overviewAgentTimeout)
			defer acancel()
			sample, terr := s.cfg.Traffic.Traffic(actx, a)
			if terr != nil {
				row.Error = terr.Error()
				return
			}
			row.Traffic = &sample
		}(a, row)
	}
	wg.Wait()

	for _, row := range out.Agents {
		if row.Traffic == nil {
			out.Fleet.Dropped++
			continue
		}
		out.Fleet.Reporting++
		out.Fleet.RxBytesPerSecond += row.Traffic.Totals.RxBytesPerSecond
		out.Fleet.TxBytesPerSecond += row.Traffic.Totals.TxBytesPerSecond
		out.Fleet.RxPacketsPerSecond += row.Traffic.Totals.RxPacketsPerSecond
		out.Fleet.TxPacketsPerSecond += row.Traffic.Totals.TxPacketsPerSecond
		out.Fleet.RxBytes += row.Traffic.Totals.RxBytes
		out.Fleet.TxBytes += row.Traffic.Totals.TxBytes
		out.Fleet.AllowedPackets += row.Traffic.Totals.AllowedPackets
		out.Fleet.DeniedPackets += row.Traffic.Totals.DeniedPackets
	}
	writeJSON(w, http.StatusOK, out)
}
