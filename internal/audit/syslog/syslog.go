// Package syslog ships management audit rows to a SIEM over syslog.
//
// The local hash-chained trail is the system of record; the syslog copy is the
// operational one (retention, correlation, alerting). Delivery is best effort and
// happens after the local append - a SIEM outage must never make the API refuse a
// legitimate request, and it must never hide that the local row exists.
package syslog

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/api"
)

// Format is the wire format of one exported row.
type Format string

// Supported formats.
const (
	// FormatRFC5424 is the modern syslog format and the default.
	FormatRFC5424 Format = "rfc5424"
	// FormatCEF is the ArcSight Common Event Format many SIEMs ingest directly.
	FormatCEF Format = "cef"
)

// ParseFormat validates an operator-supplied format name.
func ParseFormat(s string) (Format, error) {
	switch f := Format(strings.ToLower(strings.TrimSpace(s))); f {
	case "", FormatRFC5424:
		return FormatRFC5424, nil
	case FormatCEF:
		return FormatCEF, nil
	default:
		return "", fmt.Errorf("logexport: unknown syslog format %q (want rfc5424 or cef)", s)
	}
}

// Exporter writes audit rows to one syslog endpoint.
//
// It dials per export instead of holding a connection: audit volume is small, a
// long-lived UDP/TCP socket needs its own reconnect and liveness logic, and a
// stale socket that silently discards rows is worse than a dial that reports the
// failure. The management layer logs the failure and moves on.
type Exporter struct {
	network string // udp | tcp | tls
	addr    string
	format  Format
	timeout time.Duration
	tls     *tls.Config
	now     func() time.Time
}

// NewSyslog validates the endpoint and builds an exporter.
//
// Accepted addresses: "host:514", "udp://host:514", "tcp://host:601" and
// "tls://host:6514". TLS uses system roots by default; NewSyslogTLS accepts a
// private CA and an optional client certificate.
func NewSyslog(addr string, format Format, timeout time.Duration) (*Exporter, error) {
	return NewSyslogTLS(addr, format, timeout, nil)
}

// NewSyslogTLS is NewSyslog with an explicit TLS configuration. tls:// uses
// system roots when cfg is nil; callers that have a private CA pass it here.
// Plain UDP/TCP ignores cfg.
func NewSyslogTLS(addr string, format Format, timeout time.Duration, cfg *tls.Config) (*Exporter, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, fmt.Errorf("logexport: syslog address is required")
	}
	network := "udp"
	if i := strings.Index(addr, "://"); i >= 0 {
		scheme := strings.ToLower(addr[:i])
		addr = addr[i+3:]
		switch scheme {
		case "udp":
			network = "udp"
		case "tcp":
			network = "tcp"
		case "tls":
			network = "tls"
		default:
			return nil, fmt.Errorf("logexport: unsupported syslog scheme %q", scheme)
		}
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("logexport: syslog address %q: %w", addr, err)
	}
	if format == "" {
		format = FormatRFC5424
	}
	if format != FormatRFC5424 && format != FormatCEF {
		return nil, fmt.Errorf("logexport: unsupported format %q", format)
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if network == "tls" && cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	return &Exporter{network: network, addr: addr, format: format, timeout: timeout, tls: cfg, now: time.Now}, nil
}

// Export implements api.AuditExporter.
func (e *Exporter) Export(ctx context.Context, row api.AuditEntry) error {
	msg := e.encode(row)
	dialer := net.Dialer{Timeout: e.timeout}
	var conn net.Conn
	var err error
	if e.network == "tls" {
		conn, err = tls.DialWithDialer(&dialer, "tcp", e.addr, e.tls)
	} else {
		conn, err = dialer.DialContext(ctx, e.network, e.addr)
	}
	if err != nil {
		return fmt.Errorf("logexport: dial %s %s: %w", e.network, e.addr, err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
	} else {
		_ = conn.SetWriteDeadline(e.now().Add(e.timeout))
	}
	if _, err := conn.Write([]byte(msg)); err != nil {
		return fmt.Errorf("logexport: write %s %s: %w", e.network, e.addr, err)
	}
	return nil
}

func (e *Exporter) encode(row api.AuditEntry) string {
	if e.format == FormatCEF {
		return e.encodeCEF(row)
	}
	return e.encodeRFC5424(row)
}

// encodeRFC5424 renders one row. Facility 13 (log audit) is the RFC facility
// reserved for audit trails; severity follows the outcome.
func (e *Exporter) encodeRFC5424(row api.AuditEntry) string {
	pri := 13*8 + severity(row.Outcome)
	msg := fmt.Sprintf("%s %s %s", msgSafe(row.Action), msgSafe(row.Outcome), msgSafe(row.ResourceType+"/"+row.ResourceID))
	if row.ActorName != "" {
		msg += " actor=" + msgSafe(row.ActorName)
	}
	if row.SourceIP != "" {
		msg += " src=" + msgSafe(row.SourceIP)
	}
	if row.RequestID != "" {
		msg += " requestId=" + msgSafe(row.RequestID)
	}
	if row.Detail != "" {
		msg += " detail=" + msgSafe(row.Detail)
	}
	return fmt.Sprintf("<%d>1 %s - serverfw - %s [cg@32473 action=\"%s\" outcome=\"%s\" actor=\"%s\" resourceType=\"%s\" resourceId=\"%s\" requestId=\"%s\" seq=\"%d\" hash=\"%s\" prevHash=\"%s\" statusCode=\"%d\" method=\"%s\" path=\"%s\" userAgent=\"%s\"] %s\n",
		pri, row.Time.UTC().Format(time.RFC3339Nano), sanitizeToken(row.Action),
		sd(row.Action), sd(row.Outcome), sd(row.ActorName), sd(row.ResourceType), sd(row.ResourceID), sd(row.RequestID),
		row.Seq, sd(row.Hash), sd(row.PrevHash), row.StatusCode, sd(row.Method), sd(row.Path), sd(row.UserAgent), msg)
}

// encodeCEF renders the same row as a CEF event.
func (e *Exporter) encodeCEF(row api.AuditEntry) string {
	sev := severity(row.Outcome)
	return fmt.Sprintf("CEF:0|CrossGuard|Management|1.0|%s|%s %s|%d|src=%s suser=%s outcome=%s cs1Label=Resource cs1=%s cs2Label=RequestId cs2=%s cs3Label=Seq cs3=%d cs4Label=Hash cs4=%s cs5Label=PrevHash cs5=%s cs6Label=Path cs6=%s cn1Label=StatusCode cn1=%d\n",
		header(row.Action), header(row.Action), header(row.Outcome), sev,
		ext(row.SourceIP), ext(row.ActorName), ext(row.Outcome),
		ext(row.ResourceType+"/"+row.ResourceID), ext(row.RequestID),
		row.Seq, ext(row.Hash), ext(row.PrevHash), ext(row.Path), row.StatusCode)
}

func severity(outcome string) int {
	switch outcome {
	case api.OutcomeDenied, api.OutcomeFailed, api.OutcomeAborted:
		return 4 // warning
	default:
		return 6 // informational
	}
}

func sanitizeToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ']' || r == '"' {
			return '_'
		}
		return r
	}, s)
}

func msgSafe(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func sd(s string) string {
	s = msgSafe(s)
	return strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(s, "\\", "\\\\"), "\"", "\\\""), "]", "\\]")
}

func header(s string) string {
	s = msgSafe(s)
	return strings.ReplaceAll(strings.ReplaceAll(s, "\\", "\\\\"), "|", "\\|")
}

func ext(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(msgSafe(s), "\\", "\\\\"), "=", "\\="), " ", "\\ ")
	return s
}
