package policy

import (
	"net/netip"
	"testing"
)

func TestParseAddressNormalises(t *testing.T) {
	cases := map[string]string{
		"any":             "0.0.0.0/0",
		"ANY":             "0.0.0.0/0",
		" 10.0.0.5 ":      "10.0.0.5/32",
		"10.1.2.3/8":      "10.0.0.0/8",
		"192.0.2.77":      "192.0.2.77/32",
		"0.0.0.0/0":       "0.0.0.0/0",
		"255.255.255.255": "255.255.255.255/32",
	}
	for in, want := range cases {
		got, err := ParseAddress(in)
		if err != nil {
			t.Fatalf("ParseAddress(%q): %v", in, err)
		}
		if got.String() != want {
			t.Fatalf("ParseAddress(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestParseAddressRejections(t *testing.T) {
	for _, in := range []string{"", "  ", "10.0.0.256", "example.com", "10.0.0.0/33"} {
		if _, err := ParseAddress(in); err == nil {
			t.Fatalf("ParseAddress(%q) must fail", in)
		} else if IsAddressFamilyError(err) {
			t.Fatalf("ParseAddress(%q) is a syntax error, not a family error: %v", in, err)
		}
	}
}

func TestParseAddressRejectsIPv6AsFamilyError(t *testing.T) {
	for _, in := range []string{"2001:db8::1", "2001:db8::/32", "::/0", "::1"} {
		_, err := ParseAddress(in)
		if err == nil {
			t.Fatalf("ParseAddress(%q) must fail: IPv6 cannot be honoured on both targets", in)
		}
		if !IsAddressFamilyError(err) {
			t.Fatalf("ParseAddress(%q) must be reported as a family error, got %v", in, err)
		}
	}
}

func TestParsePort(t *testing.T) {
	cases := []struct {
		in   string
		want PortRange
	}{
		{"", AnyPort},
		{"any", AnyPort},
		{"ANY", AnyPort},
		{"22", PortRange{Min: 22, Max: 22}},
		{" 80-90 ", PortRange{Min: 80, Max: 90}},
		{"0", PortRange{Min: 0, Max: 0}},
		{"65535", PortRange{Min: 65535, Max: 65535}},
		{"1-1", PortRange{Min: 1, Max: 1}},
	}
	for _, tc := range cases {
		got, err := ParsePort(tc.in)
		if err != nil {
			t.Fatalf("ParsePort(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParsePort(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

func TestParsePortRejections(t *testing.T) {
	for _, in := range []string{"-1", "65536", "90-80", "80-", "http", "1.5"} {
		if _, err := ParsePort(in); err == nil {
			t.Fatalf("ParsePort(%q) must fail", in)
		}
	}
}

func TestPortRangeSemantics(t *testing.T) {
	r := PortRange{Min: 80, Max: 90}
	if !r.Contains(80) || !r.Contains(90) || r.Contains(91) {
		t.Fatal("Contains is wrong")
	}
	if !AnyPort.Contains(0) || !AnyPort.Contains(65535) {
		t.Fatal("Any must contain every port")
	}
	if !r.Overlaps(PortRange{Min: 90, Max: 100}) || r.Overlaps(PortRange{Min: 91, Max: 100}) {
		t.Fatal("Overlaps is wrong")
	}
	if !r.Overlaps(AnyPort) {
		t.Fatal("Any must overlap everything")
	}
	if r.String() != "80-90" || (PortRange{Min: 22, Max: 22}).String() != "22" || AnyPort.String() != "any" {
		t.Fatal("String is wrong")
	}
}

func TestRuleMatchNormalises(t *testing.T) {
	r := Rule{Direction: DirectionInbound, Protocol: ProtoTCP, Source: "10.1.2.3/8",
		Destination: "any", Port: "443", Process: " /usr/bin/sshd "}
	m, err := r.Match()
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	if m.Src != netip.MustParsePrefix("10.0.0.0/8") {
		t.Fatalf("source not masked: %s", m.Src)
	}
	if m.Port.Min != 443 || m.Port.Max != 443 {
		t.Fatalf("port not parsed: %+v", m.Port)
	}
	if m.Process != "/usr/bin/sshd" {
		t.Fatalf("process not trimmed: %q", m.Process)
	}
	if _, err := (Rule{Source: "nope"}).Match(); err == nil {
		t.Fatal("Match must surface an invalid source")
	}
}
