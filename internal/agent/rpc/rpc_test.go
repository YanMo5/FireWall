package rpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
)

func TestFrameRoundTrip(t *testing.T) {
	got, err := frame([]byte("hello"))
	if err != nil {
		t.Fatalf("frame: %v", err)
	}
	raw, err := unframe(got)
	if err != nil || string(raw) != "hello" {
		t.Fatalf("unframe = %q, %v", raw, err)
	}
	if _, err := unframe(got[:4]); err == nil {
		t.Fatal("truncated frame accepted")
	}
}

type fakePlane struct {
	prepared platform.CompiledPolicy
	ticket   platform.SafetyTicket
	applied  platform.CompiledPolicy
	stats    platform.Stats
}

func (f *fakePlane) PrepareSafeApply(_ context.Context, p platform.CompiledPolicy) (platform.ArmEvidence, error) {
	f.prepared = p
	return platform.ArmEvidence{Armed: true, Mechanism: "fake", CandidateRef: "candidate"}, nil
}
func (f *fakePlane) ApplyPolicy(_ context.Context, t platform.SafetyTicket, p platform.CompiledPolicy) error {
	f.ticket, f.applied = t, p
	return nil
}
func (f *fakePlane) ProbeManagementReachability(context.Context, platform.SafetyTicket) error {
	return nil
}
func (f *fakePlane) ConfirmApply(context.Context, platform.SafetyTicket) error { return nil }
func (f *fakePlane) AbortApply(context.Context, platform.SafetyTicket, error) error {
	return nil
}
func (f *fakePlane) Rollback(context.Context, string) error { return nil }
func (f *fakePlane) GetStats(context.Context) (platform.Stats, error) {
	return f.stats, nil
}
func (f *fakePlane) HealthCheck(context.Context) error { return nil }
func (f *fakePlane) StreamLogs(context.Context) (<-chan platform.LogEvent, error) {
	return make(chan platform.LogEvent), nil
}

func TestOutboundMTLSDataPlane(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	plane := &fakePlane{stats: platform.Stats{PolicyName: "outbound", Version: 9}}
	loop, err := StartOutboundLoop(ctx, plane, "agt_local")
	if err != nil {
		t.Fatalf("start outbound: %v", err)
	}
	defer loop.Close()

	policy := platform.CompiledPolicy{PolicyName: "outbound", Version: 9, SemanticFingerprint: "sha256:outbound"}
	ev, err := loop.Proxy.PrepareSafeApply(ctx, policy)
	if err != nil || !ev.Armed {
		t.Fatalf("prepare = %+v, %v", ev, err)
	}
	ticket := platform.SafetyTicket{ID: "out-ticket", Fingerprint: policy.SemanticFingerprint}
	if err := loop.Proxy.ApplyPolicy(ctx, ticket, policy); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if plane.applied.PolicyName != "outbound" || plane.ticket.ID != "out-ticket" {
		t.Fatalf("outbound command did not reach plane: %+v %+v", plane.ticket, plane.applied)
	}
	stats, err := loop.Proxy.GetStats(ctx)
	if err != nil || stats.Version != 9 {
		t.Fatalf("stats = %+v, %v", stats, err)
	}
}

func TestPeerIsAgent(t *testing.T) {
	req := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{
		Subject: pkix.Name{CommonName: "cg-agent:agt_local"},
	}}}}
	if !peerIsAgent(req, "agt_local") {
		t.Fatal("matching certificate identity was rejected")
	}
	if peerIsAgent(req, "agt_other") {
		t.Fatal("certificate identity was not bound to the claimed agent id")
	}
	if peerIsAgent(&http.Request{}, "agt_local") {
		t.Fatal("a request without a peer certificate was accepted")
	}
}

func TestRemoteErrorPreservesCode(t *testing.T) {
	err := &RemoteError{CodeValue: "linuxagent.confirm_before_probe", Message: "bad order"}
	var coded interface{ Code() string }
	if !errors.As(err, &coded) || coded.Code() == "" {
		t.Fatal("coded refusal was flattened")
	}
}
