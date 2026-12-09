package rules_test

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/rules"
)

// absenceOnlyAllowlist names released absence-only rules that deliberately stay
// in the security tier. Each entry needs a justification comment. Empty today:
// no released rule is absence-only.
var absenceOnlyAllowlist = map[string]bool{}

// TestAbsenceOnlyRulesAreHardening fails when a released rule that fires only
// on the absence of something (see rules.AbsenceOnly) is not tier: hardening
// and is not allowlisted.
func TestAbsenceOnlyRulesAreHardening(t *testing.T) {
	loader := rules.NewLoader(rules.EmbeddedFS)
	for _, dir := range rules.RuleDirs {
		loaded, err := loader.LoadDir(dir)
		if err != nil {
			t.Fatalf("LoadDir(%s): %v", dir, err)
		}
		for _, r := range loaded {
			if r.Lifecycle != "released" || !rules.AbsenceOnly(r) {
				continue
			}
			if r.Tier != core.TierHardening && !absenceOnlyAllowlist[r.ID] {
				t.Errorf("%s is absence-only but tier is %q: set tier: hardening or allowlist it with a reason", r.ID, r.Tier)
			}
		}
	}
}

func TestAbsenceOnly_Synthetic(t *testing.T) {
	not := &rules.MatchPattern{Callee: "x"}
	if !rules.AbsenceOnly(&rules.Rule{Match: rules.MatchPattern{Kind: "call", Filters: []rules.Filter{{Not: not}}}}) {
		t.Error("bare Not filter should be absence-only")
	}
	if rules.AbsenceOnly(&rules.Rule{Match: rules.MatchPattern{Kind: "call", Callee: "eval", Filters: []rules.Filter{{Not: not}}}}) {
		t.Error("callee rule is not absence-only")
	}
	if rules.AbsenceOnly(&rules.Rule{Match: rules.MatchPattern{Kind: "call", Filters: []rules.Filter{{Not: not, TaintedArgument: true}}}}) {
		t.Error("Not plus another condition is not absence-only")
	}
}
