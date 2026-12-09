package taint_test

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
)

func TestExtractFacts_UnsupportedLanguagesAndNil(t *testing.T) {
	if taint.ExtractFacts(nil, "x", nil) != nil {
		t.Error("nil file must give nil facts")
	}
	for _, lang := range []core.Language{core.LangGo, core.LangPHP, core.LangCSharp} {
		f := &ir.IRFile{Language: lang, Root: &ir.IRNode{Kind: ir.NodeKindModule}}
		if taint.ExtractFacts(f, "x", nil) != nil {
			t.Errorf("%v must give nil facts", lang)
		}
	}
}

// A hand-built Python file: def f(a): return a. Finalize gives a stable digest.
func TestExtractFacts_HandBuilt(t *testing.T) {
	build := func() *ir.IRFile {
		ret := &ir.IRNode{Kind: ir.NodeKindReturn, Attrs: map[string]any{"return_expr": "a"},
			Children: []*ir.IRNode{{Kind: ir.NodeKindUnknown, Text: "return"}, {Kind: ir.NodeKindIdentifier, Text: "a"}}}
		fn := &ir.IRNode{Kind: ir.NodeKindFunction,
			Attrs:    map[string]any{"function_name": "f", "parameters": []string{"a"}},
			Children: []*ir.IRNode{ret}}
		root := &ir.IRNode{Kind: ir.NodeKindModule, Children: []*ir.IRNode{fn}}
		ret.Parent, fn.Parent = fn, root
		for _, c := range ret.Children {
			c.Parent = ret
		}
		return &ir.IRFile{Language: core.LangPython, Path: "m.py", Root: root}
	}
	a := taint.ExtractFacts(build(), "pkg/m.py", symboltable.NewBuilder().Build(build()))
	b := taint.ExtractFacts(build(), "pkg/m.py", nil)
	if a == nil || len(a.Funcs) != 1 {
		t.Fatalf("facts = %+v", a)
	}
	fn := a.Funcs[0]
	if fn.ID != "pkg/m.py::f" || len(fn.Ret.Params) != 1 || fn.Ret.Params[0] != 0 || fn.Ret.Const {
		t.Errorf("func = %+v", fn)
	}
	if a.Digest == "" || a.Digest != b.Digest {
		t.Errorf("digests %q / %q must be equal and set", a.Digest, b.Digest)
	}
}
