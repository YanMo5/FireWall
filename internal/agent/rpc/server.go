package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/crossguard/crossguard/internal/platform"
)

// Server executes one DataPlane command for the local agent loop. It has no
// HTTP listener of its own: the only transport is the outbound Pull/Push channel,
// so there is no second management-to-agent request path to misconfigure.
type Server struct {
	plane platform.DataPlane
}

func (s *Server) invoke(ctx context.Context, req request) ([]byte, error) {
	switch req.Method {
	case "PrepareSafeApply":
		var in struct {
			Policy platform.CompiledPolicy `json:"policy"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return nil, err
		}
		ev, err := s.plane.PrepareSafeApply(ctx, in.Policy)
		if err != nil {
			return nil, err
		}
		return json.Marshal(ev)
	case "ApplyPolicy":
		var in struct {
			Ticket platform.SafetyTicket   `json:"ticket"`
			Policy platform.CompiledPolicy `json:"policy"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return nil, err
		}
		return nil, s.plane.ApplyPolicy(ctx, in.Ticket, in.Policy)
	case "ProbeManagementReachability":
		var in struct {
			Ticket platform.SafetyTicket `json:"ticket"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return nil, err
		}
		return nil, s.plane.ProbeManagementReachability(ctx, in.Ticket)
	case "ConfirmApply":
		var in struct {
			Ticket platform.SafetyTicket `json:"ticket"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return nil, err
		}
		return nil, s.plane.ConfirmApply(ctx, in.Ticket)
	case "AbortApply":
		var in struct {
			Ticket platform.SafetyTicket `json:"ticket"`
			Cause  string                `json:"cause,omitempty"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return nil, err
		}
		var cause error
		if strings.TrimSpace(in.Cause) != "" {
			cause = errors.New(in.Cause)
		}
		return nil, s.plane.AbortApply(ctx, in.Ticket, cause)
	case "Rollback":
		var in struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return nil, err
		}
		return nil, s.plane.Rollback(ctx, in.Version)
	case "GetStats":
		st, err := s.plane.GetStats(ctx)
		if err != nil {
			return nil, err
		}
		return json.Marshal(st)
	case "HealthCheck":
		return nil, s.plane.HealthCheck(ctx)
	case "StreamLogs":
		return nil, errors.New("rpc: StreamLogs is not exposed by the unary agent transport")
	default:
		return nil, fmt.Errorf("rpc: unknown method %q", req.Method)
	}
}
