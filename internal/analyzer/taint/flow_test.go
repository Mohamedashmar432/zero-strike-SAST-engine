//go:build cgo

package taint_test

import (
	"strings"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	javap "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/java"
	jsp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	pyp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
	tsp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/typescript"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
)

// flowCase is one At query: the use is the identifier `name` on the line that
// carries the marker USE (in the source text, as a comment).
type flowCase struct {
	name   string
	src    string
	use    string // identifier at the marked line
	wantOK bool
	want   taint.FlowState
	kinds  bool // FlowSanitized only: expect a non-empty kind set
}

func parseFlow(t *testing.T, lang core.Language, src string) *ir.IRFile {
	t.Helper()
	var f *ir.IRFile
	var err error
	switch lang {
	case core.LangPython:
		f, _, err = pyp.NewIRBuilder().Build("m.py", []byte(src))
	case core.LangJavaScript:
		f, _, err = jsp.NewIRBuilder().Build("m.js", []byte(src))
	case core.LangTypeScript:
		f, _, err = tsp.NewIRBuilder().Build("m.ts", []byte(src))
	default:
		f, _, err = javap.NewIRBuilder().Build("M.java", []byte(src))
	}
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func findUse(t *testing.T, f *ir.IRFile, src, name string) *ir.IRNode {
	t.Helper()
	line := 0
	for i, l := range strings.Split(src, "\n") {
		if strings.Contains(l, "USE") {
			line = i + 1
		}
	}
	if line == 0 {
		t.Fatal("no USE marker")
	}
	var got *ir.IRNode
	ir.Walk(f.Root, func(n *ir.IRNode) bool {
		if got == nil && n.Kind == ir.NodeKindIdentifier && n.Text == name && n.Location.StartLine == line {
			got = n
		}
		return true
	})
	if got == nil {
		t.Fatalf("identifier %q not found on line %d", name, line)
	}
	return got
}

func runFlowCases(t *testing.T, lang core.Language, cases []flowCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := parseFlow(t, lang, c.src)
			res := taint.BuildContextWithOptions(f, symboltable.NewBuilder().Build(f), nil, taint.Options{})
			if res.Flow == nil {
				t.Fatal("no FlowMap")
			}
			ff, ok := res.Flow.At(findUse(t, f, c.src, c.use), c.use)
			if ok != c.wantOK {
				t.Fatalf("ok = %v (%+v), want %v", ok, ff, c.wantOK)
			}
			if ok && ff.State != c.want {
				t.Fatalf("state = %v (%+v), want %v", ff.State, ff, c.want)
			}
			if c.kinds && ff.Kinds == 0 {
				t.Fatalf("sanitized with no kinds: %+v", ff)
			}
		})
	}
}

// TestFlowNilForLegacyAndOtherLanguages: no overlay means no behaviour change.
func TestFlowNilForLegacyAndOtherLanguages(t *testing.T) {
	f := parseFlow(t, core.LangPython, "def f(x):\n    x = 'a'\n    g(x)\n")
	symbols := symboltable.NewBuilder().Build(f)
	if r := taint.BuildContextWithOptions(f, symbols, nil, taint.Options{Legacy: true}); r.Flow != nil {
		t.Error("legacy mode built a FlowMap")
	}
	if r := taint.BuildContextWithOptions(f, symbols, nil, taint.Options{}); r.Flow == nil {
		t.Error("default mode built no FlowMap")
	}
	var nilMap *taint.FlowMap
	if _, ok := nilMap.At(&ir.IRNode{}, "x"); ok {
		t.Error("nil FlowMap answered")
	}
	g := &ir.IRFile{Language: core.LangGo, Root: &ir.IRNode{Kind: ir.NodeKindModule}}
	if r := taint.BuildContextWithOptions(g, symbols, nil, taint.Options{}); r.Flow != nil {
		t.Error("Go built a FlowMap")
	}
}

func TestFlowCovers(t *testing.T) {
	clean := taint.FlowFact{State: taint.FlowClean}
	if !clean.Covers(taint.KindShell, true, false, false) || !clean.Covers(0, false, false, false) {
		t.Error("clean must cover every sink")
	}
	san := taint.FlowFact{State: taint.FlowSanitized, Kinds: taint.Set(taint.KindShell)}
	if !san.Covers(taint.KindShell, true, false, false) {
		t.Error("shell sanitizer must cover shell")
	}
	if san.Covers(taint.KindSQL, true, false, false) || san.Covers(0, false, false, false) {
		t.Error("shell sanitizer must not cover sql or an unkinded sink")
	}
	if (taint.FlowFact{State: taint.FlowTainted}).Covers(taint.KindShell, true, true, true) {
		t.Error("tainted covers nothing")
	}
}
