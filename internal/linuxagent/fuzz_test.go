package linuxagent

import (
	"strings"
	"testing"
)

// FuzzParseFingerprint covers the one parser that reads text produced outside
// the process (nft output / audit copies). A wrong answer here is a drift
// detection bug that is invisible in normal operation: the agent would either
// accept a ruleset it did not load or report drift forever.
//
// Invariants:
//  1. success means a non-empty value that contains none of the delimiters the
//     parser stops at, and the value really is what follows the marker in the
//     input (quoted or bare form);
//  2. the canonical live form of any accepted value parses back to that value,
//     so a value that came from a file header survives a kernel round trip.
func FuzzParseFingerprint(f *testing.F) {
	const fp = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, seed := range []string{
		"",
		"not a ruleset",
		"# cg:fingerprint=" + fp,
		"chain cgmeta {\n\t\treturn comment \"cg:fingerprint=" + fp + "\"\n\t}",
		"cg:fingerprint=",
		"cg:fingerprint=\"\"",
		"cg:fingerprint=abc;",
		"cg:fingerprint=\"abc\" }",
		"cg:fingerprint=a=b",
		"cg:fingerprint=\"" + fp,
		"cg:fingerprint=" + fp + "\r\n",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, listing string) {
		value, err := ParseFingerprint(listing)
		if err != nil {
			return
		}
		if value == "" {
			t.Fatal("empty fingerprint returned with a nil error")
		}
		if strings.ContainsAny(value, "\" \t\r\n;,}]") {
			t.Fatalf("accepted value %q still contains a delimiter", value)
		}
		if !strings.Contains(listing, FingerprintMarker+"="+value) &&
			!strings.Contains(listing, FingerprintMarker+"=\""+value) {
			t.Fatalf("value %q does not follow the marker in %q", value, listing)
		}
		live := "chain cgmeta {\n\t\treturn comment \"" + FingerprintMarker + "=" + value + "\"\n\t}"
		again, err := ParseFingerprint(live)
		if err != nil {
			t.Fatalf("value %q is not readable from the live listing form: %v", value, err)
		}
		if again != value {
			t.Fatalf("live round trip changed the value: %q -> %q", value, again)
		}
	})
}
