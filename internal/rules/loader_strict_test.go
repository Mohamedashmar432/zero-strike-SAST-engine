package rules_test

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/rules"
)

const strictRuleBase = `id: ZS-TEST-001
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
match:
  kind: call
  callee: eval
`

func memFS(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for k, v := range files {
		m[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return m
}

func TestStrictDecode_RejectsUnknownKey(t *testing.T) {
	fsys := memFS(map[string]string{"d/r.yaml": strictRuleBase + "  calee_pattern: x\n"})
	_, err := rules.NewLoader(fsys).LoadDir("d")
	if err == nil {
		t.Fatal("expected an error for a misspelled match key")
	}
	if !strings.Contains(err.Error(), "calee_pattern") {
		t.Errorf("error should name the unknown key, got: %v", err)
	}
}

func TestLenientDecode_WarnsOnce(t *testing.T) {
	fsys := memFS(map[string]string{"d/r.yaml": strictRuleBase + "  calee_pattern: x\n  other_typo: y\n"})
	var warnings []string
	l := rules.NewLoaderWithOptions(fsys, rules.LoaderOptions{
		AllowUnknownFields: true,
		Warnf:              func(f string, a ...any) { warnings = append(warnings, f) },
	})
	loaded, err := l.LoadDir("d")
	if err != nil {
		t.Fatalf("lenient load failed: %v", err)
	}
	if len(loaded) != 1 || loaded[0].ID != "ZS-TEST-001" || loaded[0].Match.Callee != "eval" {
		t.Fatalf("rule not decoded after lenient fallback: %+v", loaded)
	}
	if len(warnings) != 1 {
		t.Errorf("want exactly one warning per file, got %d", len(warnings))
	}
}

func TestLenientDecode_CleanFileDoesNotWarn(t *testing.T) {
	fsys := memFS(map[string]string{"d/r.yaml": strictRuleBase})
	n := 0
	l := rules.NewLoaderWithOptions(fsys, rules.LoaderOptions{AllowUnknownFields: true, Warnf: func(string, ...any) { n++ }})
	if _, err := l.LoadDir("d"); err != nil || n != 0 {
		t.Fatalf("err=%v warnings=%d, want none", err, n)
	}
}

// An empty file decodes to an empty rule, which the validator (not the decoder)
// must reject; the decoder must not fail with a bare io.EOF.
func TestEmptyFile_NoError(t *testing.T) {
	fsys := memFS(map[string]string{"d/r.yaml": ""})
	_, err := rules.NewLoader(fsys).LoadDir("d")
	if err != nil && strings.Contains(err.Error(), "EOF") {
		t.Fatalf("empty file surfaced io.EOF: %v", err)
	}
}

func TestAllEmbeddedRulesLoadStrict(t *testing.T) {
	loader := rules.NewLoader(rules.EmbeddedFS)
	total := 0
	for _, dir := range rules.RuleDirs {
		loaded, err := loader.LoadDir(dir)
		if err != nil {
			t.Fatalf("strict LoadDir(%s): %v", dir, err)
		}
		total += len(loaded)
	}
	if total < 600 {
		t.Errorf("expected about 603 embedded rules, loaded %d", total)
	}
}
