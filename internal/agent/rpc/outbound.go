package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// OutboundLoop is the single-node proof of the agent-outbound direction:
// management listens, the agent dials out with mTLS, long-polls for commands and
// pushes each result back. It is also the shape a remote agent uses; only the
// listener address and certificate provisioning differ.
type OutboundLoop struct {
	Addr  string
	Proxy *OutboundProxy
	mgr   *Manager
	srv   *http.Server
	ln    net.Listener
	stop  context.CancelFunc
	once  sync.Once
}

func (l *OutboundLoop) Close() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		if l.stop != nil {
			l.stop()
		}
		if l.srv != nil {
			_ = l.srv.Close()
		}
		if l.ln != nil {
			_ = l.ln.Close()
		}
	})
}

type wireCommand struct {
	ID      string          `json:"id"`
	Method  string          `json:"method"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

type wireResult struct {
	ID      string          `json:"id"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Code    string          `json:"code,omitempty"`
	Error   string          `json:"error,omitempty"`
}

// Manager is the management-side rendezvous. It owns one command queue per
// agent and one result channel per in-flight command.
type Manager struct {
	mu     sync.Mutex
	queues map[string]chan wireCommand
	waits  map[string]chan wireResult
	next   atomic.Uint64
}

func newManager() *Manager {
	return &Manager{
		queues: make(map[string]chan wireCommand),
		waits:  make(map[string]chan wireResult),
	}
}

func (m *Manager) queue(agentID string) chan wireCommand {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.queues[agentID]
	if q == nil {
		q = make(chan wireCommand, 16)
		m.queues[agentID] = q
	}
	return q
}

func (m *Manager) call(ctx context.Context, agentID, method string, in any, out any) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("rpc: encode %s: %w", method, err)
	}
	id := fmt.Sprintf("cmd-%d-%d", time.Now().UnixNano(), m.next.Add(1))
	ch := make(chan wireResult, 1)
	m.mu.Lock()
	m.waits[id] = ch
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.waits, id)
		m.mu.Unlock()
	}()

	select {
	case m.queue(agentID) <- wireCommand{ID: id, Method: method, Payload: payload}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case res := <-ch:
		if res.Code != "" || res.Error != "" {
			return &RemoteError{CodeValue: res.Code, Message: res.Error}
		}
		if out == nil {
			return nil
		}
		if err := json.Unmarshal(res.Payload, out); err != nil {
			return fmt.Errorf("rpc: decode %s: %w", method, err)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) pull(ctx context.Context, agentID string) (wireCommand, error) {
	select {
	case cmd := <-m.queue(agentID):
		return cmd, nil
	case <-time.After(20 * time.Second):
		return wireCommand{}, nil
	case <-ctx.Done():
		return wireCommand{}, ctx.Err()
	}
}

func (m *Manager) push(result wireResult) error {
	m.mu.Lock()
	ch := m.waits[result.ID]
	m.mu.Unlock()
	if ch == nil {
		return fmt.Errorf("rpc: result for unknown command %q", result.ID)
	}
	select {
	case ch <- result:
	default:
	}
	return nil
}

func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 2 {
		http.Error(w, "gRPC requires HTTP/2", http.StatusHTTPVersionNotSupported)
		return
	}
	if r.URL.Path != ServicePath || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxFrame+5))
	if err != nil {
		http.Error(w, "read rpc body", http.StatusBadRequest)
		return
	}
	payload, err := unframe(raw)
	status, msg := "0", ""
	if err != nil {
		status, msg = "13", err.Error()
		payload = nil
	}
	var req request
	if len(payload) > 0 && err == nil {
		if err := json.Unmarshal(payload, &req); err != nil {
			status, msg = "13", "decode request: "+err.Error()
			payload = nil
		}
	}
	var out []byte
	if status == "0" {
		switch req.Method {
		case "Pull":
			var in struct {
				AgentID string `json:"agentId"`
			}
			if err := json.Unmarshal(req.Payload, &in); err != nil {
				status, msg = "13", err.Error()
				break
			}
			if !peerIsAgent(r, in.AgentID) {
				status, msg = "13", "agent identity does not match the mTLS certificate"
				break
			}
			cmd, perr := m.pull(r.Context(), in.AgentID)
			if perr != nil {
				status, msg = "13", perr.Error()
				break
			}
			out, _ = json.Marshal(cmd)
		case "Push":
			var in struct {
				AgentID string     `json:"agentId"`
				Result  wireResult `json:"result"`
			}
			if err := json.Unmarshal(req.Payload, &in); err != nil {
				status, msg = "13", err.Error()
				break
			}
			if !peerIsAgent(r, in.AgentID) {
				status, msg = "13", "agent identity does not match the mTLS certificate"
				break
			}
			if err := m.push(in.Result); err != nil {
				status, msg = "13", err.Error()
			}
		default:
			status, msg = "13", "manager: unknown method "+req.Method
		}
	}
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Grpc-Encoding", "identity")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(http.StatusOK)
	if len(out) > 0 {
		if framed, ferr := frame(out); ferr == nil {
			_, _ = w.Write(framed)
		}
	}
	w.Header().Set("Grpc-Status", status)
	w.Header().Set("Grpc-Message", msg)
}

// peerIsAgent ties the claimed agent id to the client certificate CN. The CA
// verifies possession; this check stops one enrolled agent from claiming another
// agent's command queue.
func peerIsAgent(r *http.Request, claimed string) bool {
	if claimed == "" || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	cn := r.TLS.PeerCertificates[0].Subject.CommonName
	const prefix = "cg-agent:"
	return strings.HasPrefix(cn, prefix) && strings.TrimPrefix(cn, prefix) == claimed
}

// OutboundProxy is the management-side platform.DataPlane. Every method is a
// command queued to the agent that dialed in; the agent executes it and pushes
// the result back on the same mTLS channel.
type OutboundProxy struct {
	mgr     *Manager
	agentID string
}

func (p *OutboundProxy) PrepareSafeApply(ctx context.Context, policy platform.CompiledPolicy) (platform.ArmEvidence, error) {
	var out platform.ArmEvidence
	err := p.mgr.call(ctx, p.agentID, "PrepareSafeApply", struct {
		Policy platform.CompiledPolicy `json:"policy"`
	}{Policy: policy}, &out)
	return out, err
}

func (p *OutboundProxy) ApplyPolicy(ctx context.Context, ticket platform.SafetyTicket, policy platform.CompiledPolicy) error {
	return p.mgr.call(ctx, p.agentID, "ApplyPolicy", struct {
		Ticket platform.SafetyTicket   `json:"ticket"`
		Policy platform.CompiledPolicy `json:"policy"`
	}{Ticket: ticket, Policy: policy}, nil)
}

func (p *OutboundProxy) ProbeManagementReachability(ctx context.Context, ticket platform.SafetyTicket) error {
	return p.mgr.call(ctx, p.agentID, "ProbeManagementReachability", struct {
		Ticket platform.SafetyTicket `json:"ticket"`
	}{Ticket: ticket}, nil)
}

func (p *OutboundProxy) ConfirmApply(ctx context.Context, ticket platform.SafetyTicket) error {
	return p.mgr.call(ctx, p.agentID, "ConfirmApply", struct {
		Ticket platform.SafetyTicket `json:"ticket"`
	}{Ticket: ticket}, nil)
}

func (p *OutboundProxy) AbortApply(ctx context.Context, ticket platform.SafetyTicket, cause error) error {
	reason := ""
	if cause != nil {
		reason = cause.Error()
	}
	return p.mgr.call(ctx, p.agentID, "AbortApply", struct {
		Ticket platform.SafetyTicket `json:"ticket"`
		Cause  string                `json:"cause,omitempty"`
	}{Ticket: ticket, Cause: reason}, nil)
}

func (p *OutboundProxy) Rollback(ctx context.Context, version string) error {
	return p.mgr.call(ctx, p.agentID, "Rollback", struct {
		Version string `json:"version"`
	}{Version: version}, nil)
}

func (p *OutboundProxy) GetStats(ctx context.Context) (platform.Stats, error) {
	var out platform.Stats
	err := p.mgr.call(ctx, p.agentID, "GetStats", struct{}{}, &out)
	return out, err
}

func (p *OutboundProxy) HealthCheck(ctx context.Context) error {
	return p.mgr.call(ctx, p.agentID, "HealthCheck", struct{}{}, nil)
}

func (p *OutboundProxy) StreamLogs(context.Context) (<-chan platform.LogEvent, error) {
	return nil, errors.New("rpc: StreamLogs is not implemented by the outbound unary transport")
}

// StartOutboundLoop starts the management listener and the local agent client.
func StartOutboundLoop(parent context.Context, plane platform.DataPlane, agentID string) (*OutboundLoop, error) {
	if agentID == "" {
		return nil, errors.New("rpc: outbound agent id is required")
	}
	tlsPair, err := NewLoopbackTLS(agentID)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("rpc: listen: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	mgr := newManager()
	srv := &http.Server{Handler: mgr, TLSConfig: tlsPair.Server}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	client, err := NewClient("https://"+ln.Addr().String(), tlsPair.Client)
	if err != nil {
		cancel()
		_ = ln.Close()
		return nil, err
	}
	loop := &OutboundLoop{Addr: ln.Addr().String(), Proxy: &OutboundProxy{mgr: mgr, agentID: agentID}, mgr: mgr, srv: srv, ln: ln, stop: cancel}
	go runAgent(ctx, client, plane, agentID)
	return loop, nil
}

func runAgent(ctx context.Context, client *Client, plane platform.DataPlane, agentID string) {
	server := &Server{plane: plane}
	for {
		var cmd wireCommand
		if err := client.invoke(ctx, "Pull", struct {
			AgentID string `json:"agentId"`
		}{AgentID: agentID}, &cmd); err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if cmd.Method == "" {
			continue
		}
		out, err := server.invoke(ctx, request{Method: cmd.Method, Payload: cmd.Payload})
		res := wireResult{ID: cmd.ID, Payload: out}
		if err != nil {
			res.Error = err.Error()
			var coded interface{ Code() string }
			if errors.As(err, &coded) {
				res.Code = coded.Code()
			}
		}
		for attempt := 0; attempt < 3; attempt++ {
			if err := client.invoke(ctx, "Push", struct {
				AgentID string     `json:"agentId"`
				Result  wireResult `json:"result"`
			}{AgentID: agentID, Result: res}, nil); err == nil {
				break
			}
			if ctx.Err() != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// Compile-time check: the outbound proxy is a DataPlane.
var _ platform.DataPlane = (*OutboundProxy)(nil)
