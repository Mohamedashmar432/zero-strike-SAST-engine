package rules_test

import (
	"strings"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/rules"
)

func sinkKindRule(extraTop, cwe string) string {
	return `id: ZS-TEST-002
name: t
version: "1"
language: python
category: injection
severity: high
confidence: high
description: d
message: m
lifecycle: released
tier: security
rationale: r
fix_suggestion: f
cwe: [` + cwe + `]
` + extraTop + `match:
  kind: call
  callee: eval
  filters:
    - tainted_argument: true
    - argument_count: 1
`
}

func loadOne(t *testing.T, src string) (*rules.Rule, error) {
	t.Helper()
	got, err := rules.NewLoader(memFS(map[string]string{"d/r.yaml": src})).LoadDir("d")
	if err != nil {
		return nil, err
	}
	return got[0], nil
}

func TestSinkKind_ExplicitFieldAcceptedAndCopied(t *testing.T) {
	r, err := loadOne(t, sinkKindRule("sink_kind: html\n", "CWE-78"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Match.Filters[0].SinkKind != "html" {
		t.Errorf("tainted filter kind = %q, want html", r.Match.Filters[0].SinkKind)
	}
	if r.Match.Filters[1].SinkKind != "" {
		t.Errorf("non-taint filter must not carry a kind, got %q", r.Match.Filters[1].SinkKind)
	}
}

func TestSinkKind_InferredFromFirstCWE(t *testing.T) {
	for cwe, want := range map[string]string{
		"CWE-89": "sql", "CWE-78": "shell", "CWE-77": "shell", "CWE-22": "path", "CWE-73": "path",
		"CWE-79": "html", "CWE-601": "redirect", "CWE-94": "code", "CWE-95": "code", "CWE-90": "ldap",
		"CWE-643": "xpath", "CWE-943": "nosql", "CWE-117": "log", "CWE-918": "url",
		"CWE-502": "deserialization", "CWE-1336": "template",
	} {
		r, err := loadOne(t, sinkKindRule("", cwe))
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Match.Filters[0].SinkKind; got != want {
			t.Errorf("%s: kind %q, want %q", cwe, got, want)
		}
	}
	r, _ := loadOne(t, sinkKindRule("", "CWE-327"))
	if r.Match.Filters[0].SinkKind != "" {
		t.Error("an unmapped CWE must infer no kind")
	}
}

func TestSinkKind_NoneOptsOutAndUnknownRejected(t *testing.T) {
	r, err := loadOne(t, sinkKindRule("sink_kind: none\n", "CWE-78"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Match.Filters[0].SinkKind != "none" {
		t.Errorf("none must be kept (it blocks inference), got %q", r.Match.Filters[0].SinkKind)
	}
	if _, err := loadOne(t, sinkKindRule("sink_kind: banana\n", "CWE-78")); err == nil || !strings.Contains(err.Error(), "sink_kind") {
		t.Errorf("unknown sink_kind must be rejected, got %v", err)
	}
}
