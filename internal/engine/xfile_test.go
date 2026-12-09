//go:build cgo

package engine_test

import (
	"context"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/engine"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/findings"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	pythonparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// fakeView resolves calls by callee spelling and seeds functions by name.
type fakeView struct {
	calls map[string]xfile.Summary // keyed by callee_src
	byKey map[string]xfile.Summary // filled from the IR
	seeds map[string][]xfile.Fact  // keyed by function name
	fkeys map[string][]xfile.Fact
}

func newFakeView(f *ir.IRFile, calls map[string]xfile.Summary, seeds map[string][]xfile.Fact) *fakeView {
	v := &fakeView{calls: calls, seeds: seeds, byKey: map[string]xfile.Summary{}, fkeys: map[string][]xfile.Fact{}}
	ir.Walk(f.Root, func(n *ir.IRNode) bool {
		switch n.Kind {
		case ir.NodeKindCall:
			if src, _ := n.Attrs["callee_src"].(string); src != "" {
				if s, ok := calls[src]; ok {
					v.byKey[xfile.NodeKey(n.Location)] = s
				}
			}
		case ir.NodeKindFunction:
			if name, _ := n.Attrs["function_name"].(string); name != "" {
				if s, ok := seeds[name]; ok {
					v.fkeys[xfile.NodeKey(n.Location)] = s
				}
			}
		}
		return true
	})
	return v
}

func (v *fakeView) ParamSeeds(k string) ([]xfile.Fact, bool) { s, ok := v.fkeys[k]; return s, ok }
func (v *fakeView) Callee(k string) (xfile.Summary, int, bool) {
	s, ok := v.byKey[k]
	return s, 0, ok
}
func (v *fakeView) InheritedBases(string) []string { return nil }
func (v *fakeView) InheritedFrameworks() []string  { return nil }
func (v *fakeView) DepsDigest() string             { return "" }

func matchWithView(t *testing.T, src string, calls map[string]xfile.Summary, seeds map[string][]xfile.Fact, nilView bool) ([]engine.MatchResult, *engine.MatchContext) {
	t.Helper()
	_, idx := loadPythonRules(t)
	irFile, _, err := pythonparser.NewIRBuilder().Build("test.py", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	opts := analyzer.Options{}
	if !nilView {
		opts.XFile = newFakeView(irFile, calls, seeds)
	}
	ar, err := analyzer.NewWithOptions(opts).Analyze(context.Background(), irFile)
	if err != nil {
		t.Fatal(err)
	}
	mc := &engine.MatchContext{Index: idx, File: ar, Source: []byte(src)}
	res, err := engine.New().Match(context.Background(), mc)
	if err != nil {
		t.Fatal(err)
	}
	return res, mc
}

func evidenceOf(t *testing.T, res []engine.MatchResult, mc *engine.MatchContext, rule string) (string, bool) {
	t.Helper()
	for _, r := range res {
		if r.Rule.ID == rule {
			f := findings.BuildFinding(r, mc, mc.Source)
			return f.Metadata[core.EvidenceMetaKey], true
		}
	}
	return "", false
}

const popenSrc = `import os
from flask import request

def handler():
    name = request.args["cmd"]
    os.popen(clean(name))
`

func TestXFile_NilViewByteIdentical(t *testing.T) {
	srcs := []string{popenSrc, "import os\ndef f(a):\n    os.popen(a)\n", "import os\nx = helper()\nos.popen(x)\n"}
	for _, src := range srcs {
		with, _ := matchWithView(t, src, nil, nil, true)
		_, idx := loadPythonRules(t)
		base := matchSource(t, idx, src)
		if len(with) != len(base) {
			t.Fatalf("nil view changed match count: %d vs %d", len(with), len(base))
		}
		for i := range with {
			if with[i].Rule.ID != base[i].Rule.ID || with[i].TaintedVar != base[i].TaintedVar || with[i].CrossFile {
				t.Fatalf("nil view changed match %d: %+v vs %+v", i, with[i], base[i])
			}
		}
	}
}

func TestXFile_SanitizerHelperUnderSink(t *testing.T) {
	// Without the view the wrapped call still fires (argument is tainted).
	res, _ := matchWithView(t, popenSrc, nil, nil, true)
	if !hasRule(res, "ZS-PY-013") {
		t.Fatal("baseline: os.popen(clean(name)) must fire without a view")
	}
	// clean() returns only sanitizer-covered data for every kind: no finding.
	san := map[string]xfile.Summary{"clean": {San: &xfile.SanSummary{Kinds: 0xFFFF, Params: []int{0}}}}
	res, _ = matchWithView(t, popenSrc, san, nil, false)
	if hasRule(res, "ZS-PY-013") {
		t.Fatal("sanitizer helper covering all kinds must clear the sink")
	}
	// A helper that ignores the argument (constant) also clears it.
	res, _ = matchWithView(t, popenSrc, map[string]xfile.Summary{"clean": {Const: true}}, nil, false)
	if hasRule(res, "ZS-PY-013") {
		t.Fatal("constant helper must clear the sink")
	}
	// A pass-through helper keeps the finding.
	res, _ = matchWithView(t, popenSrc, map[string]xfile.Summary{"clean": {Params: []int{0}}}, nil, false)
	if !hasRule(res, "ZS-PY-013") {
		t.Fatal("pass-through helper must keep the finding")
	}
	// A helper whose return never reads parameter 0 clears it.
	two := "import os\nfrom flask import request\n\ndef handler():\n    name = request.args['cmd']\n    os.popen(clean(name, 'x'))\n"
	res, _ = matchWithView(t, two, map[string]xfile.Summary{"clean": {Params: []int{1}}}, nil, false)
	if hasRule(res, "ZS-PY-013") {
		t.Fatal("parameter the return never reads must not carry taint")
	}
}

func TestXFile_ConstantHelperWithOpen(t *testing.T) {
	src := "def f():\n    open(base_dir())\n"
	_, idx := loadPythonRules(t)
	if !hasRule(matchSource(t, idx, src), "ZS-PY-008") {
		t.Fatal("baseline: open(call()) fires ZS-PY-008")
	}
	res, _ := matchWithView(t, src, map[string]xfile.Summary{"base_dir": {Const: true}}, nil, false)
	if hasRule(res, "ZS-PY-008") {
		t.Fatal("open() of a cross-file constant must not fire")
	}
	res, _ = matchWithView(t, src, map[string]xfile.Summary{"base_dir": {Src: true}}, nil, false)
	if !hasRule(res, "ZS-PY-008") {
		t.Fatal("open() of a non-constant helper must still fire")
	}
}

const urlSrc = `import urllib.request

def handler():
    urllib.request.urlopen(fetch_target())
`

func TestXFile_SourceReturningInlineCall(t *testing.T) {
	// ZS-PY-015 carries require_real_source: needs a strong fact.
	res, _ := matchWithView(t, urlSrc, nil, nil, true)
	if hasRule(res, "ZS-PY-015") {
		t.Fatal("baseline: unresolved call is not a real source")
	}
	res, mc := matchWithView(t, urlSrc, map[string]xfile.Summary{"fetch_target": {Src: true, XFile: true}}, nil, false)
	if !hasRule(res, "ZS-PY-015") {
		t.Fatal("a source-returning resolved call must fire ZS-PY-015")
	}
	if ev, _ := evidenceOf(t, res, mc, "ZS-PY-015"); ev != core.EvidenceCrossFile {
		t.Fatalf("evidence = %q, want cross-file-flow", ev)
	}
	// A weak summary does not satisfy require_real_source.
	res, _ = matchWithView(t, urlSrc, map[string]xfile.Summary{"fetch_target": {Weak: true, XFile: true}}, nil, false)
	if hasRule(res, "ZS-PY-015") {
		t.Fatal("weak call result must not satisfy require_real_source")
	}
}

func TestXFile_EvidenceLabels(t *testing.T) {
	// matched: weak parameter taint, no view.
	weakSrc := "import os\ndef f(a):\n    os.popen(a)\n"
	res, mc := matchWithView(t, weakSrc, nil, nil, true)
	if ev, ok := evidenceOf(t, res, mc, "ZS-PY-013"); !ok || ev != core.EvidenceMatched {
		t.Fatalf("weak param: evidence %q ok=%v, want matched", ev, ok)
	}
	// data-flow: a real source in the same file.
	flowSrc := "import os\nfrom flask import request\ndef f():\n    a = request.args['x']\n    os.popen(a)\n"
	res, mc = matchWithView(t, flowSrc, nil, nil, true)
	if ev, _ := evidenceOf(t, res, mc, "ZS-PY-013"); ev != core.EvidenceDataFlow {
		t.Fatalf("same-file source: evidence %q, want data-flow", ev)
	}
	// cross-file-flow: strong incoming fact crossing a file boundary.
	seeds := map[string][]xfile.Fact{"f": {{Level: xfile.Strong, XFile: true}}}
	res, mc = matchWithView(t, weakSrc, nil, seeds, false)
	if ev, _ := evidenceOf(t, res, mc, "ZS-PY-013"); ev != core.EvidenceCrossFile {
		t.Fatalf("strong cross-file seed: evidence %q, want cross-file-flow", ev)
	}
	// weak cross-file taint stays matched.
	seeds = map[string][]xfile.Fact{"f": {{Level: xfile.Weak, XFile: true}}}
	res, mc = matchWithView(t, weakSrc, nil, seeds, false)
	if ev, _ := evidenceOf(t, res, mc, "ZS-PY-013"); ev != core.EvidenceMatched {
		t.Fatalf("weak cross-file: evidence %q, want matched", ev)
	}
	// a closed function called only with constants is clean.
	seeds = map[string][]xfile.Fact{"f": {{Level: xfile.Clean}}}
	res, _ = matchWithView(t, weakSrc, nil, seeds, false)
	if hasRule(res, "ZS-PY-013") {
		t.Fatal("closed function with clean incoming facts must not fire")
	}
}
