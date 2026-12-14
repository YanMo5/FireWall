package linux

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// LogSource is the data-plane log stream consumed by the management plane.
type LogSource interface {
	Stream(ctx context.Context) (<-chan platform.LogEvent, error)
}

// JournalLogSource follows kernel messages, where nft log statements land.
// nft does not write to an application channel; journald is the transport.
type JournalLogSource struct {
	Path    string
	Since   string
	AgentID string
}

func NewJournalLogSource(agentID ...string) *JournalLogSource {
	id := "agt_local"
	if len(agentID) > 0 && agentID[0] != "" {
		id = agentID[0]
	}
	return &JournalLogSource{Path: "/usr/bin/journalctl", Since: "now", AgentID: id}
}

func (s *JournalLogSource) Stream(ctx context.Context) (<-chan platform.LogEvent, error) {
	path := s.Path
	if path == "" {
		path = "/usr/bin/journalctl"
	}
	since := s.Since
	if since == "" {
		since = "now"
	}
	cmd := exec.CommandContext(ctx, path, "-k", "-f", "-o", "cat", "--since", since)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("linuxagent: journal stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("linuxagent: start journalctl: %w", err)
	}
	out := make(chan platform.LogEvent, 256)
	go func() {
		defer close(out)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 4096), 256<<10)
		for sc.Scan() {
			if ev, ok := ParseJournalLine(s.AgentID, sc.Text()); ok {
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
		_ = cmd.Wait()
	}()
	return out, nil
}

var journalPrefix = regexp.MustCompile("^CG policy=([^ ]+) version=([0-9]+) rule=([^ ]+)(?: action=([^ ]+))?")

// ParseJournalLine parses the stable prefix emitted by ruleExpr. Missing packet
// fields are left empty rather than guessed; the row still answers "which rule
// logged this line".
func ParseJournalLine(agentID, line string) (platform.LogEvent, bool) {
	m := journalPrefix.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return platform.LogEvent{}, false
	}
	ev := platform.LogEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		AgentID:   agentID,
		Policy:    m[1],
		RuleID:    m[3],
		Action:    "observed",
	}
	if len(m) > 4 && m[4] != "" {
		ev.Action = m[4]
	}
	if v, err := strconv.Atoi(m[2]); err == nil {
		ev.Version = v
	}
	for _, f := range strings.Fields(line) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		switch k {
		case "SRC":
			ev.Src = v
		case "DST":
			ev.Dst = v
		case "PROTO":
			ev.Proto = strings.ToLower(v)
		case "SPT":
			ev.Sport, _ = strconv.Atoi(v)
		case "DPT":
			ev.Dport, _ = strconv.Atoi(v)
		case "IN":
			if v != "" {
				ev.Direction = "inbound"
			}
		case "OUT":
			if v != "" && ev.Direction == "" {
				ev.Direction = "outbound"
			}
		}
	}
	return ev, true
}
