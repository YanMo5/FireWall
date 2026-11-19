package policy

import (
	"fmt"
	"strconv"
	"strings"
)

// PortRange is an inclusive L4 destination port range. The zero value is the
// invalid range 0-0, never "any"; Any must be set explicitly.
type PortRange struct {
	Any bool
	Min uint16
	Max uint16
}

// AnyPort is the explicit "no port condition" range.
var AnyPort = PortRange{Any: true}

// ParsePort validates a policy "port" value: "" / "any", "22", or "80-90".
func ParsePort(s string) (PortRange, error) {
	t := strings.TrimSpace(s)
	if t == "" || strings.EqualFold(t, "any") {
		return AnyPort, nil
	}
	lo, hi, found := strings.Cut(t, "-")
	min, err := parsePortNum(lo)
	if err != nil {
		return PortRange{}, err
	}
	if !found {
		return PortRange{Min: min, Max: min}, nil
	}
	max, err := parsePortNum(hi)
	if err != nil {
		return PortRange{}, err
	}
	if max < min {
		return PortRange{}, fmt.Errorf("reversed port range %q", t)
	}
	return PortRange{Min: min, Max: max}, nil
}

func parsePortNum(s string) (uint16, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return 0, fmt.Errorf("empty port number")
	}
	v, err := strconv.ParseUint(t, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("port %q is not a 0-65535 decimal number", t)
	}
	return uint16(v), nil
}

// Contains reports whether port falls inside the range.
func (p PortRange) Contains(port uint16) bool {
	if p.Any {
		return true
	}
	return port >= p.Min && port <= p.Max
}

// Overlaps reports whether two ranges share at least one port.
func (p PortRange) Overlaps(o PortRange) bool {
	if p.Any || o.Any {
		return true
	}
	return p.Min <= o.Max && o.Min <= p.Max
}

// String renders the range in policy syntax.
func (p PortRange) String() string {
	switch {
	case p.Any:
		return "any"
	case p.Min == p.Max:
		return strconv.FormatUint(uint64(p.Min), 10)
	default:
		return strconv.FormatUint(uint64(p.Min), 10) + "-" + strconv.FormatUint(uint64(p.Max), 10)
	}
}
