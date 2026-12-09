package taint_test

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
)

func buildLang(lang core.Language, legacy bool, stmts ...*ir.IRNode) taint.Result {
	file := &ir.IRFile{Language: lang, Root: &ir.IRNode{Kind: ir.NodeKindModule, Children: stmts}}
	return taint.BuildContextWithOptions(file, symboltable.NewBuilder().Build(file), nil, taint.Options{Legacy: legacy})
}

func pySource(name string) *ir.IRNode {
	return assignment(name, "request.args.get('x')", ident("_"))
}

func TestIntCastClearsAllKinds(t *testing.T) {
	r := buildLang(core.LangPython, false, pySource("x"), assignment("x", "int(x)", ident("x")))
	if r.Tainted["x"] {
		t.Error("int(x) must clear taint")
	}
	if _, ok := r.Residual["x"]; ok {
		t.Error("an all-kinds cast leaves no residual")
	}
}

func TestResidual_WrongKindStaysTaintedForKindedRule(t *testing.T) {
	r := buildLang(core.LangPython, false, pySource("x"), assignment("x", "html.escape(x)", ident("x")))
	if r.Tainted["x"] {
		t.Error("html.escape output is not generally tainted")
	}
	res, ok := r.Residual["x"]
	if !ok || !res.Except.Has(taint.KindHTML) || res.Except.Has(taint.KindShell) {
		t.Errorf("residual = %+v, want html-only", res)
	}
	if res.Weak {
		t.Error("operand came from request.args, so the residual is not weak")
	}
}

// Residuals propagate through plain re-assignment and intersect.
func TestResidual_PropagatesAndIntersects(t *testing.T) {
	r := buildLang(core.LangPython, false,
		pySource("x"),
		assignment("a", "html.escape(x)", ident("x")),
		assignment("b", "'ls ' + a", ident("a")),
	)
	if r.Tainted["b"] {
		t.Error("b only holds sanitized data")
	}
	if res := r.Residual["b"]; !res.Except.Has(taint.KindHTML) || res.Except.Has(taint.KindShell) {
		t.Errorf("b residual = %+v", res)
	}
}

func TestSanitizer_PartialArgsStayTainted(t *testing.T) {
	// foo(shlex.quote(a), b) with b tainted is still tainted through b.
	r := buildLang(core.LangPython, false,
		pySource("b"),
		assignment("c", "foo(shlex.quote(a), b)", ident("b")),
	)
	if !r.Tainted["c"] {
		t.Error("tainted sibling operand b must keep c tainted")
	}
	// A tainted source expression outside the sanitizer too.
	r = buildLang(core.LangPython, false,
		assignment("d", "shlex.quote(a) + request.args.get('q')", ident("a")),
	)
	if !r.Tainted["d"] {
		t.Error("an inline source outside the sanitizer keeps d tainted")
	}
}

func TestSanitizer_AllClearAfterStrip(t *testing.T) {
	r := buildLang(core.LangPython, false, pySource("x"), assignment("y", "shlex.quote(x)", ident("x")))
	if r.Tainted["y"] {
		t.Error("y is shell-quoted")
	}
	if res := r.Residual["y"]; !res.Except.Has(taint.KindShell) {
		t.Errorf("y residual = %+v, want shell", res)
	}
}

func TestResidual_WeakOperand(t *testing.T) {
	// A bare function parameter sanitized: the residual is weak.
	fn := &ir.IRNode{Kind: ir.NodeKindFunction, Attrs: map[string]any{"parameters": []string{"p"}},
		Children: []*ir.IRNode{assignment("q", "html.escape(p)", ident("p"))}}
	r := buildLang(core.LangPython, false, fn)
	if res, ok := r.Residual["q"]; !ok || !res.Weak {
		t.Errorf("residual = %+v, want weak", res)
	}
}

func TestLegacyKeepsOldVerdicts(t *testing.T) {
	r := buildLang(core.LangPython, true, pySource("x"), assignment("x", "html.escape(x)", ident("x")))
	if r.Tainted["x"] || len(r.Residual) != 0 {
		t.Errorf("legacy: html.escape clears everything and records no residual (%v, %v)", r.Tainted["x"], r.Residual)
	}
	// Legacy's unanchored check also lets a sanitized operand hide a tainted sibling.
	r = buildLang(core.LangPython, true, pySource("b"), assignment("c", "foo(shlex.quote(a), b)", ident("b")))
	if r.Tainted["c"] {
		t.Error("legacy behaviour changed: foo(shlex.quote(a), b) was clean before")
	}
}

func TestResidual_ReassignedTaintedClearsResidual(t *testing.T) {
	r := buildLang(core.LangPython, false,
		pySource("x"), assignment("x", "html.escape(x)", ident("x")), pySource("x"))
	if !r.Tainted["x"] {
		t.Error("x re-tainted")
	}
	if _, ok := r.Residual["x"]; ok {
		t.Error("residual must be dropped when x is tainted again")
	}
}
