package policy

import (
	"strings"
	"testing"
)

// FuzzParseAddress pins the two properties the rest of the pipeline relies on:
//
//  1. a value is either rejected or returns a valid, masked IPv4 prefix — never
//     a half-parsed prefix and never IPv6 (the MVP would silently diverge on it);
//  2. normalisation is a fixed point: rendering the prefix and parsing it again
//     yields the same prefix, so "10.0.0.5" and "10.0.0.5/32" cannot end up as
//     two different selectors on the two platforms.
//
// The seed corpus runs as an ordinary unit test on every `go test`, so this file
// also guards the documented examples without waiting for the CI fuzz stage.
func FuzzParseAddress(f *testing.F) {
	for _, seed := range []string{
		"any", "ANY", "  Any  ",
		"0.0.0.0/0", "255.255.255.255/32", "10.0.0.0/8",
		"192.0.2.5", "192.0.2.5/32", "203.0.113.128/25",
		"", "   ", "1.2.3.4/33", "1.2.3.256", "300.1.1.1",
		"2001:db8::1", "::ffff:192.0.2.5", "10.0.0.0/8/8", "any/0",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		p, err := ParseAddress(raw)
		if err != nil {
			return
		}
		if !p.IsValid() {
			t.Fatalf("accepted %q but returned an invalid prefix", raw)
		}
		if !p.Addr().Is4() {
			t.Fatalf("accepted %q as non-IPv4 prefix %s", raw, p)
		}
		if p != p.Masked() {
			t.Fatalf("%q produced the unmasked prefix %s", raw, p)
		}
		again, err := ParseAddress(p.String())
		if err != nil {
			t.Fatalf("normalised form %q of %q is not accepted again: %v", p.String(), raw, err)
		}
		if again != p {
			t.Fatalf("%q normalised to %s but re-parsed as %s", raw, p, again)
		}
	})
}

// FuzzParsePort does the same for the uint16 port selector. The relevant bug
// classes are a signed comparison (0/65535 endpoints), a wrap on an
// out-of-range literal (65536 becoming 0) and a reversed range being accepted.
func FuzzParsePort(f *testing.F) {
	for _, seed := range []string{
		"any", "", "  ", "0", "1", "22", "65535",
		"0-0", "0-65535", "8000-8080", "22-22",
		"65536", "8080-8000", "-1", "22-", "-", "1-2-3", "0x16", " 53 ",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		p, err := ParsePort(raw)
		if err != nil {
			return
		}
		if p.Any {
			if !p.Contains(0) || !p.Contains(65535) {
				t.Fatalf("%q accepted as any but does not contain the whole port space", raw)
			}
		} else if p.Min > p.Max {
			t.Fatalf("%q accepted as the reversed range %s", raw, p.String())
		}
		again, err := ParsePort(p.String())
		if err != nil {
			t.Fatalf("normalised form %q of %q is not accepted again: %v", p.String(), raw, err)
		}
		if again != p {
			t.Fatalf("%q normalised to %s but re-parsed as %s", raw, p, again)
		}
		if !p.Contains(p.Min) || !p.Contains(p.Max) {
			t.Fatalf("%q lost one of its own endpoints", raw)
		}
		if p.Any && strings.Contains(p.String(), "-") {
			t.Fatalf("%q rendered as a range %q instead of \"any\"", raw, p.String())
		}
	})
}
