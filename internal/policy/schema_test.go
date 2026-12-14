package policy

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Paths are relative to internal/policy; the schema is shipped next to the
// examples so editors and CI consume exactly the same file.
const (
	schemaPath      = "../../schemas/firewall-v1.schema.json"
	exampleJSON     = "../../examples/edge-web.json"
	exampleYAML     = "../../examples/edge-web.yaml"
	exampleBaseline = "../../examples/linux-baseline.json"
	exampleServer   = "../../examples/server-web.json"
)

func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return doc
}

// at walks a decoded JSON document. A wrong path is a test failure rather than a
// nil dereference, because a silently renamed keyword must not weaken the check.
func at(t *testing.T, doc any, path ...string) any {
	t.Helper()
	cur := doc
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			t.Fatalf("path %v: %q is not an object", path, key)
		}
		next, ok := m[key]
		if !ok {
			t.Fatalf("path %v: missing key %q", path, key)
		}
		cur = next
	}
	return cur
}

func enumAt(t *testing.T, doc any, path ...string) []string {
	t.Helper()
	raw, ok := at(t, doc, path...).([]any)
	if !ok {
		t.Fatalf("path %v: not an array", path)
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("path %v: enum value %v is not a string", path, v)
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func wantSet(values ...string) []string {
	sort.Strings(values)
	return values
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func loadExample(t *testing.T, path string) Policy {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		t.Fatalf("parse %s strictly: %v", path, err)
	}
	if dec.More() {
		t.Fatalf("%s: trailing data after the policy document", path)
	}
	return p
}

// TestSchemaMatchesTheGoModel keeps the published schema and the Go model from
// drifting apart. Without this, an editor would accept a document the engine
// refuses (or worse, the reverse).
func TestSchemaMatchesTheGoModel(t *testing.T) {
	schema := readJSONFile(t, schemaPath)

	if got := at(t, schema, "$schema"); got != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("$schema=%v, want draft 2020-12", got)
	}
	if got := at(t, schema, "additionalProperties"); got != false {
		t.Fatal("the root must be closed (additionalProperties: false) so a typo cannot be ignored")
	}
	if got := at(t, schema, "$defs", "rule", "additionalProperties"); got != false {
		t.Fatal("rules must be closed (additionalProperties: false)")
	}
	if got := at(t, schema, "properties", "apiVersion", "const"); got != APIVersionV1 {
		t.Fatalf("apiVersion const=%v, want %q", got, APIVersionV1)
	}
	if got := at(t, schema, "properties", "kind", "const"); got != KindPolicy {
		t.Fatalf("kind const=%v, want %q", got, KindPolicy)
	}

	checks := []struct {
		field string
		want  []string
	}{
		{"direction", wantSet(string(DirectionInbound), string(DirectionOutbound), string(DirectionBoth))},
		{"action", wantSet(string(ActionAllow), string(ActionDeny))},
		{"protocol", wantSet(string(ProtoTCP), string(ProtoUDP), string(ProtoICMP), string(ProtoAny))},
	}
	for _, tc := range checks {
		got := enumAt(t, schema, "$defs", "rule", "properties", tc.field, "enum")
		if !sameStrings(got, tc.want) {
			t.Fatalf("%s enum=%v, want %v", tc.field, got, tc.want)
		}
	}

	// The extension slots must exist in the published schema, otherwise a policy
	// that the model accepts would be rejected by every editor.
	for _, slot := range []string{"process", "user"} {
		if _, ok := at(t, schema, "$defs", "rule", "properties", slot).(map[string]any); !ok {
			t.Fatalf("schema is missing the %q extension slot", slot)
		}
	}
}

// TestSchemaDeclaresTheServerCatalog keeps the published schema in step with the
// server-firewall model: a catalog or management entry the engine accepts must be
// expressible in an editor, and both definitions stay closed so a typo is an
// error rather than a silently ignored exposure statement.
func TestSchemaDeclaresTheServerCatalog(t *testing.T) {
	schema := readJSONFile(t, schemaPath)
	for _, def := range []string{"service", "managementEndpoint"} {
		if got := at(t, schema, "$defs", def, "additionalProperties"); got != false {
			t.Fatalf("$defs.%s must be closed (additionalProperties: false)", def)
		}
	}
	if got := enumAt(t, schema, "$defs", "service", "properties", "protocol", "enum"); !sameStrings(got, wantSet("tcp", "udp")) {
		t.Fatalf("service protocol enum = %v", got)
	}
	if got := enumAt(t, schema, "$defs", "managementEndpoint", "properties", "protocol", "enum"); !sameStrings(got, wantSet("tcp", "udp")) {
		t.Fatalf("management protocol enum = %v", got)
	}
	// A catalog-only document must be expressible: the schema cannot both allow
	// it at L1 (Go) and require non-empty spec.rules.
	anyOf, ok := at(t, schema, "$defs", "spec", "anyOf").([]any)
	if !ok || len(anyOf) != 2 {
		t.Fatalf("spec.anyOf must offer rules-or-services, got %v", at(t, schema, "$defs", "spec", "anyOf"))
	}
}

// TestSchemaPortPatternCoversRanges proves the port pattern accepts a legal
// range and rejects out-of-range or malformed values. It compiles the pattern
// that is actually shipped, not a copy.
func TestSchemaPortPatternCoversRanges(t *testing.T) {
	schema := readJSONFile(t, schemaPath)
	entries, ok := at(t, schema, "$defs", "port", "anyOf").([]any)
	if !ok {
		t.Fatal("$defs.port.anyOf is not an array")
	}
	var patterns []*regexp.Regexp
	for _, e := range entries {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if p, ok := m["pattern"].(string); ok {
			patterns = append(patterns, regexp.MustCompile(p))
		}
	}
	if len(patterns) < 2 {
		t.Fatalf("expected a single-port and a range pattern, got %d", len(patterns))
	}
	accept := func(s string) bool {
		for _, re := range patterns {
			if re.MatchString(s) {
				return true
			}
		}
		return false
	}
	// 0 is a legal uint16 endpoint and the semantic contract fixture exercises it
	// (port-zero / port-max), so the schema has to accept it: the published
	// contract and the parser must agree or a client cannot trust either.
	for _, good := range []string{"0", "1", "22", "65535", "0-65535", "8000-8080", "1-65535"} {
		if !accept(good) {
			t.Fatalf("schema port pattern rejects valid value %q", good)
		}
	}
	for _, bad := range []string{"65536", "70000", "22-", "-22", "8-7-6", "22.5", "0-", "-0"} {
		if accept(bad) {
			t.Fatalf("schema port pattern accepts invalid value %q", bad)
		}
	}
}

// TestSchemaIsShapeOnlyAndCodeOwnsRangeSemantics documents the split: the schema
// cannot see that a range is reversed, so L1 must still refuse it.
func TestSchemaIsShapeOnlyAndCodeOwnsRangeSemantics(t *testing.T) {
	p := loadExample(t, exampleJSON)
	p.Spec.Rules[0].Port = "8080-8000"
	vs := p.Validate()
	if !vs.Has(CodeInvalidPort) {
		t.Fatalf("a reversed range passes the JSON pattern, so L1 must reject it: %v", vs)
	}
}

// TestExamplePoliciesAreValid keeps the shipped examples honest. An example that
// does not validate is worse than no example at all.
func TestExamplePoliciesAreValid(t *testing.T) {
	for _, path := range []string{exampleJSON, exampleBaseline, exampleServer} {
		p := loadExample(t, path)
		if vs := p.Validate(); len(vs) != 0 {
			t.Fatalf("%s: example must validate, got %v", path, vs)
		}
		if p.Spec.DefaultAction != ActionDeny {
			t.Fatalf("%s: examples must default to deny", path)
		}
	}
}

// TestExamplesStayInSync keeps the YAML mirror from drifting away from the JSON
// document the CLI actually consumes.
func TestExamplesStayInSync(t *testing.T) {
	yamlRaw, err := os.ReadFile(exampleYAML)
	if err != nil {
		t.Fatalf("read %s: %v", exampleYAML, err)
	}
	if !strings.Contains(string(yamlRaw), "yaml-language-server: $schema=") {
		t.Fatalf("%s must point editors at the schema via a $schema hint; a $schema *field* would be refused by the strict decoder", exampleYAML)
	}
	yamlIDs := ruleIDsInYAML(t, string(yamlRaw))
	jsonIDs := ruleIDsOf(t, loadExample(t, exampleJSON))
	if !sameStrings(yamlIDs, jsonIDs) {
		t.Fatalf("yaml rule ids %v != json rule ids %v", yamlIDs, jsonIDs)
	}
}

var yamlIDLine = regexp.MustCompile(`(?m)^\s*-\s*id:\s*([A-Za-z0-9][A-Za-z0-9_.:-]*)`)

func ruleIDsInYAML(t *testing.T, raw string) []string {
	t.Helper()
	var ids []string
	for _, m := range yamlIDLine.FindAllStringSubmatch(raw, -1) {
		ids = append(ids, m[1])
	}
	if len(ids) == 0 {
		t.Fatal("no rule ids found in the YAML example")
	}
	sort.Strings(ids)
	return ids
}

func ruleIDsOf(t *testing.T, p Policy) []string {
	t.Helper()
	ids := make([]string, 0, len(p.Spec.Rules))
	for _, r := range p.Spec.Rules {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	return ids
}

// TestUserExtensionSlotIsModelledNotIgnored proves the reserved dimension is
// accepted at L1/L2 (so tooling can round-trip it) and is left for L3 to refuse.
func TestUserExtensionSlotIsModelledNotIgnored(t *testing.T) {
	p := loadExample(t, exampleJSON)
	p.Spec.Rules[0].User = "  svc_payments  "
	if vs := p.Validate(); len(vs) != 0 {
		t.Fatalf("a well-formed user selector must pass L1/L2, got %v", vs)
	}
	m, err := p.Spec.Rules[0].Match()
	if err != nil {
		t.Fatalf("match: %v", err)
	}
	if m.User != "svc_payments" {
		t.Fatalf("user selector not normalised: %q", m.User)
	}
	if !HasUserRules(p) {
		t.Fatal("HasUserRules must see the selector")
	}

	p.Spec.Rules[0].User = "svc/payments"
	if vs := p.Validate(); !vs.Has(CodeInvalidValue) {
		t.Fatalf("a malformed user selector must be rejected, got %v", vs)
	}
}

// TestSchemaDeclaresEveryRequiredRuleField mirrors the CLI's
// DisallowUnknownFields, so an editor and the engine agree that a typo is an
// error rather than a shadowed selector.
func TestSchemaDeclaresEveryRequiredRuleField(t *testing.T) {
	schema := readJSONFile(t, schemaPath)
	props, ok := at(t, schema, "$defs", "rule", "properties").(map[string]any)
	if !ok {
		t.Fatal("rule properties are not an object")
	}
	if _, ok := props["directionn"]; ok {
		t.Fatal("the schema must not declare a typo'd field")
	}
	for _, must := range []string{"id", "priority", "direction", "action", "protocol", "source", "destination", "port", "log"} {
		if _, ok := props[must]; !ok {
			t.Fatalf("schema is missing rule field %q", must)
		}
	}
}
