//go:build cgo

package engine_test

import (
	"context"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/engine"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	jsparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	tsparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/typescript"
)

// matchWithSource is matchJSSource/matchTSSource plus MatchContext.Source,
// which the structural merge filter reads.
func matchWithSource(t *testing.T, idx *engine.RuleIndex, ts bool, src string) []engine.MatchResult {
	t.Helper()
	var irFile *ir.IRFile
	var err error
	if ts {
		irFile, _, err = tsparser.NewIRBuilder().Build("test.ts", []byte(src))
	} else {
		irFile, _, err = jsparser.NewIRBuilder().Build("test.js", []byte(src))
	}
	if err != nil {
		t.Fatalf("build IR: %v", err)
	}
	ar, err := analyzer.New(false).Analyze(context.Background(), irFile)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	res, err := engine.New().Match(context.Background(), &engine.MatchContext{Index: idx, File: ar, Source: []byte(src)})
	if err != nil {
		t.Fatalf("match: %v", err)
	}
	return res
}

// Phase 3 WP12: ZS-JS-193 / ZS-TS-193, recursive merge without a key guard,
// proven only by strong taint on the source object.

const mergeBodyLoop = `
function mergeBody(target, req) {
  const source = req.body;
  for (const key of Object.keys(source)) {
    GUARD
    if (typeof source[key] === 'object' && source[key] !== null) {
      mergeBody(target[key], { body: source[key] });
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
`

func mergeSrc(guard string) string {
	out := ""
	for i := 0; i < len(mergeBodyLoop); {
		if i+5 <= len(mergeBodyLoop) && mergeBodyLoop[i:i+5] == "GUARD" {
			out += guard
			i += 5
			continue
		}
		out += string(mergeBodyLoop[i])
		i++
	}
	return out
}

func TestProtoPollutionMerge_JS(t *testing.T) {
	idx := loadJSRules(t)
	if !hasRule(matchWithSource(t, idx, false, mergeSrc("")), "ZS-JS-193") {
		t.Error("ZS-JS-193 must fire on an unguarded recursive merge of a request body")
	}
	for name, guard := range map[string]string{
		"proto":       `if (key === '__proto__') continue;`,
		"constructor": `if (key === "constructor" || key === "prototype") continue;`,
	} {
		if hasRule(matchWithSource(t, idx, false, mergeSrc(guard)), "ZS-JS-193") {
			t.Errorf("ZS-JS-193 must stay silent with a %s key guard", name)
		}
	}
	// A comment mentioning __proto__ is not a guard.
	if !hasRule(matchWithSource(t, idx, false, mergeSrc("// no __proto__ check here")), "ZS-JS-193") {
		t.Error("a comment must not count as a guard")
	}
}

func TestProtoPollutionMerge_JSSilent(t *testing.T) {
	idx := loadJSRules(t)
	weak := "function merge(target, source) { for (const key of Object.keys(source)) { if (typeof source[key] === 'object') { merge(target[key], source[key]); } else { target[key] = source[key]; } } return target; }\n"
	if hasRule(matchWithSource(t, idx, false, weak), "ZS-JS-193") {
		t.Error("ZS-JS-193 must not fire on a weakly seeded source parameter")
	}
	flat := "function copy(target, req) { const source = req.body; for (const key of Object.keys(source)) { target[key] = source[key]; } return target; }\n"
	if hasRule(matchWithSource(t, idx, false, flat), "ZS-JS-193") {
		t.Error("ZS-JS-193 must not fire on a flat copy that never recurses")
	}
	fe := "function mergeFE(target, req) { const source = req.body; Object.keys(source).forEach(function (key) { if (typeof source[key] === 'object') { mergeFE(target[key], { body: source[key] }); } else { target[key] = source[key]; } }); return target; }\n"
	if !hasRule(matchWithSource(t, idx, false, fe), "ZS-JS-193") {
		t.Error("ZS-JS-193 must fire through a forEach callback")
	}
}

func TestProtoPollutionMerge_TS(t *testing.T) {
	idx := loadTSRules(t)
	src := "function mergeBody(target: any, req: any) { const source = req.body; for (const key of Object.keys(source)) { if (typeof source[key] === 'object') { mergeBody(target[key], { body: source[key] }); } else { target[key] = source[key]; } } return target; }\n"
	if !hasRule(matchWithSource(t, idx, true, src), "ZS-TS-193") {
		t.Error("ZS-TS-193 must fire on an unguarded recursive merge of a request body")
	}
}
