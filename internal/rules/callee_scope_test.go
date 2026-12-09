package rules_test

import (
	"sort"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/rules"
)

// limitsCallee reports whether a filter at the top level of a match restricts
// which callee the rule applies to.
func limitsCallee(f rules.Filter) bool {
	return f.CalleePattern != "" || f.CalleeCanonical != "" || f.CalleeMatches != ""
}

// TestCallRulesDeclareCalleeScope is a lint over the embedded released rules: a
// `kind: call` rule with no `callee` must say what it applies to, through a
// top-level callee-limiting filter, or declare `any_callee: true`. A rule that
// silently matches every call is the defect the match-level callee_pattern fix
// closed (ZS-JAVA-052 and seven others).
func TestCallRulesDeclareCalleeScope(t *testing.T) {
	loader := rules.NewLoader(rules.EmbeddedFS)
	var flagged []string
	var calls int
	for _, dir := range rules.RuleDirs {
		loaded, err := loader.LoadDir(dir)
		if err != nil {
			t.Fatalf("LoadDir(%s): %v", dir, err)
		}
		for _, r := range loaded {
			if r.Lifecycle != "released" || r.Match.Kind != "call" || r.Match.Callee != "" {
				continue
			}
			calls++
			if r.Match.AnyCallee {
				continue
			}
			scoped := false
			for _, f := range r.Match.Filters {
				if limitsCallee(f) {
					scoped = true
					break
				}
			}
			if !scoped {
				flagged = append(flagged, r.ID)
			}
		}
	}
	if calls == 0 {
		t.Fatal("lint saw no callee-less call rules; the loader or the filter is broken")
	}
	sort.Strings(flagged)
	if len(flagged) > 0 {
		t.Errorf("%d call rule(s) have no callee limit and no any_callee: true: %v", len(flagged), flagged)
	}
}

// TestMatchCalleePatternBecomesFilter pins the loader fix: a match-level
// callee_pattern is carried as the first filter of the rule.
func TestMatchCalleePatternBecomesFilter(t *testing.T) {
	loader := rules.NewLoader(rules.EmbeddedFS)
	loaded, err := loader.Load("data/java/ZS-JAVA-052.yaml")
	if err != nil || len(loaded) != 1 {
		t.Fatalf("Load: %v (%d rules)", err, len(loaded))
	}
	m := loaded[0].Match
	if len(m.Filters) == 0 || m.Filters[0].CalleePattern == "" {
		t.Fatalf("first filter must be the match-level callee_pattern, got %+v", m.Filters)
	}
	if len(m.Filters) < 3 {
		t.Errorf("declared filters must follow the callee_pattern filter, got %d filters", len(m.Filters))
	}
	if m.Filters[1].CalleePattern != "" {
		t.Errorf("only the leading filter should be the converted pattern, got %+v", m.Filters[1])
	}
}
