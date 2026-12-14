package syslog

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/api"
)

func auditRow() api.AuditEntry {
	return api.AuditEntry{
		ID: "aud_1", Seq: 7, Time: time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC),
		ActorName: "admin", ActorRole: api.RoleAdmin, Action: api.ActionPolicyApply,
		ResourceType: "policy", ResourceID: "pol_1", Outcome: api.OutcomeSucceeded,
		SourceIP: "10.1.2.3", RequestID: "req_1", Detail: "line1\nline2",
	}
}

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func readDatagram(t *testing.T, conn *net.UDPConn) string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64<<10)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(buf[:n])
}

func TestNewSyslogRefusesWhatItCannotDo(t *testing.T) {
	cases := []struct{ addr, format, want string }{
		{"", "", "required"},
		{"tls://siem", "rfc5424", "address"},
		{"http://siem:514", "rfc5424", "unsupported"},
		{"siem", "rfc5424", "address"},
		{"127.0.0.1:514", "json", "format"},
	}
	for _, tc := range cases {
		if _, err := NewSyslog(tc.addr, Format(tc.format), time.Second); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("NewSyslog(%q,%q) = %v, want mention of %q", tc.addr, tc.format, err, tc.want)
		}
	}
	if f, err := ParseFormat(""); err != nil || f != FormatRFC5424 {
		t.Fatalf("empty format = %v, %v", f, err)
	}
	if _, err := NewSyslog("tls://siem.example:6514", FormatRFC5424, time.Second); err != nil {
		t.Fatalf("tls syslog endpoint was refused: %v", err)
	}
}

func TestExportRFC5424CarriesTheAuditFacts(t *testing.T) {
	conn := listenUDP(t)
	exp, err := NewSyslog(conn.LocalAddr().String(), FormatRFC5424, time.Second)
	if err != nil {
		t.Fatalf("NewSyslog: %v", err)
	}
	if err := exp.Export(context.Background(), auditRow()); err != nil {
		t.Fatalf("export: %v", err)
	}
	msg := readDatagram(t, conn)
	for _, want := range []string{
		"<110>1 ", "serverfw", api.ActionPolicyApply, "policy/pol_1",
		"actor=admin", "src=10.1.2.3", "requestId=req_1", "[cg@32473 ",
		"seq=\"7\"", "hash=\"\"", "prevHash=\"\"", "statusCode=\"0\"", "line1 line2",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("RFC5424 message is missing %q:\n%s", want, msg)
		}
	}
}

func TestExportCEFAndSeverity(t *testing.T) {
	conn := listenUDP(t)
	exp, err := NewSyslog("udp://"+conn.LocalAddr().String(), FormatCEF, time.Second)
	if err != nil {
		t.Fatalf("NewSyslog: %v", err)
	}
	row := auditRow()
	row.Outcome = api.OutcomeDenied
	if err := exp.Export(context.Background(), row); err != nil {
		t.Fatalf("export: %v", err)
	}
	msg := readDatagram(t, conn)
	for _, want := range []string{
		"CEF:0|CrossGuard|Management|1.0|", "suser=admin", "outcome=denied",
		"cs1Label=Resource cs1=policy/pol_1", "src=10.1.2.3",
		"cs3Label=Seq cs3=7", "cs4Label=Hash cs4=", "cn1Label=StatusCode cn1=0",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("CEF message is missing %q:\n%s", want, msg)
		}
	}
	if !strings.Contains(msg, "|4|") {
		t.Fatalf("denied event must carry CEF severity 4: %s", msg)
	}

	rfc, err := NewSyslog(conn.LocalAddr().String(), FormatRFC5424, time.Second)
	if err != nil {
		t.Fatalf("NewSyslog rfc: %v", err)
	}
	if err := rfc.Export(context.Background(), row); err != nil {
		t.Fatalf("export rfc: %v", err)
	}
	if got := readDatagram(t, conn); !strings.HasPrefix(got, "<108>1 ") {
		t.Fatalf("denied audit row must use warning severity 108: %s", got)
	}
}
