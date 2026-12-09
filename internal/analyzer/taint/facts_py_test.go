//go:build cgo

package taint_test

import (
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/fwdetect"
	pyp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

func TestFactsPy_ClassDaoShape(t *testing.T) {
	f := pyFacts(t, `from .repo import UserRepo

class Svc(Base):
    def __init__(self, repo: UserRepo, x=1):
        self.repo = repo
        self.dao = UserRepo()

    @staticmethod
    def run(a, b):
        return self.repo.find(a, k=b)

def make():
    return Svc(1)

dao = UserRepo()
`)
	if len(f.Imports) != 1 || f.Imports[0].Source != ".repo" || f.Imports[0].Imported != "UserRepo" {
		t.Fatalf("imports = %+v", f.Imports)
	}
	if len(f.Classes) != 1 || f.Classes[0].Name != "Svc" || !reflect.DeepEqual(f.Classes[0].Bases, []string{"Base"}) {
		t.Fatalf("classes = %+v", f.Classes)
	}
	_, init := funcNamed(t, f, "__init__")
	if init.Class != "Svc" || !reflect.DeepEqual(init.ParamTypes, []string{"", "UserRepo", ""}) || init.ParamDefaults[2] != "1" {
		t.Fatalf("__init__ = %+v", init)
	}
	if len(init.ThisFields) != 2 {
		t.Fatalf("this fields = %+v", init.ThisFields)
	}
	byName := map[string]int{}
	for i, b := range init.ThisFields {
		byName[b.Name] = i
	}
	if b := init.ThisFields[byName["repo"]]; b.FromParam != 1 {
		t.Errorf("repo binding = %+v", b)
	}
	if b := init.ThisFields[byName["dao"]]; b.TypeExpr != "UserRepo" || b.FromCall < 0 {
		t.Errorf("dao binding = %+v", b)
	}
	_, run := funcNamed(t, f, "run")
	if !run.Static || run.Class != "Svc" {
		t.Errorf("run = %+v", run)
	}
	_, find := callNamed(t, f, "self.repo.find")
	if find.Recv != "self.repo" || find.Name != "find" || len(find.Args) != 1 || !reflect.DeepEqual(find.Args[0].Params, ints(0)) {
		t.Errorf("find call = %+v", find)
	}
	if !reflect.DeepEqual(find.KwNames, []string{"k"}) || !reflect.DeepEqual(find.KwArgs[0].Params, ints(1)) {
		t.Errorf("kwargs = %+v / %+v", find.KwNames, find.KwArgs)
	}
	_, mk := funcNamed(t, f, "make")
	if mk.RetType != "Svc" {
		t.Errorf("RetType = %q", mk.RetType)
	}
	if len(f.ModuleBindings) != 1 || f.ModuleBindings[0].Name != "dao" || f.ModuleBindings[0].TypeExpr != "UserRepo" {
		t.Errorf("module bindings = %+v", f.ModuleBindings)
	}
}

func TestFactsPy_ImportsAndAll(t *testing.T) {
	f := pyFacts(t, "import os as o\nfrom m import *\n__all__ = ['a', 'b']\n")
	var local []string
	for _, im := range f.Imports {
		local = append(local, im.Local+"|"+im.Imported+"|"+im.Source+"|"+im.Kind)
	}
	want := []string{"*|*|m|star", "o||os|import"}
	if !reflect.DeepEqual(local, want) {
		t.Errorf("imports = %v want %v", local, want)
	}
	if !f.HasAll || !reflect.DeepEqual(f.AllNames, []string{"a", "b"}) {
		t.Errorf("all = %v %v", f.HasAll, f.AllNames)
	}
}

func TestFactsPy_SanitizerSplit(t *testing.T) {
	f := pyFacts(t, "def f(a, b):\n    os.system('ls ' + shlex.quote(a) + b)\n")
	_, c := callNamed(t, f, "os.system")
	d := c.Args[0]
	if !reflect.DeepEqual(d.Params, ints(1)) {
		t.Errorf("raw params = %v", d.Params)
	}
	if d.San == nil || !reflect.DeepEqual(d.San.Params, ints(0)) || d.San.Kinds == 0 {
		t.Errorf("san = %+v", d.San)
	}
	if d.Const {
		t.Error("must not be const")
	}
}

func TestFactsPy_SourceBlanking(t *testing.T) {
	f := pyFacts(t, "def f():\n    x = make(request.args['q'])\n    y = request.args.get('n')\n    return x\n")
	_, fn := funcNamed(t, f, "f")
	if fn.Ret.Source {
		t.Error("x = make(<source>) must not be a source itself")
	}
	_, mk := callNamed(t, f, "make")
	if len(mk.Args) != 1 || !mk.Args[0].Source {
		t.Errorf("make args = %+v", mk.Args)
	}
	if len(fn.Ret.Calls) != 1 || f.Calls[fn.Ret.Calls[0]].Callee != "make" {
		t.Errorf("ret = %+v", fn.Ret)
	}
	// A direct accessor call keeps its callee text and is a source.
	g := pyFacts(t, "def g():\n    y = request.args.get('n')\n    return y\n")
	_, gf := funcNamed(t, g, "g")
	if !gf.Ret.Source {
		t.Errorf("accessor call must be a source: %+v", gf.Ret)
	}
}

func TestFactsPy_BranchUnionAndConst(t *testing.T) {
	f := pyFacts(t, `def f(a, b):
    q = "x"
    if b:
        q = q + a
    return q

def g():
    return "k"

def h(a):
    q = a
    q = "clean"
    return q
`)
	_, fn := funcNamed(t, f, "f")
	if fn.Ret.Const || !reflect.DeepEqual(fn.Ret.Params, ints(0)) {
		t.Errorf("f.Ret = %+v", fn.Ret)
	}
	_, g := funcNamed(t, f, "g")
	if !g.Ret.Const {
		t.Errorf("g.Ret = %+v", g.Ret)
	}
	_, h := funcNamed(t, f, "h")
	if !h.Ret.Const {
		t.Errorf("h.Ret = %+v (a top-level reassignment overwrites)", h.Ret)
	}
}

func TestFactsPy_NestedFreeVariable(t *testing.T) {
	f := pyFacts(t, `def outer(a):
    q = request.args.get("n")
    def inner():
        return q
    def inner2():
        return a
    return inner
`)
	_, in := funcNamed(t, f, "inner")
	if !in.Ret.Source {
		t.Errorf("inner.Ret = %+v, want the enclosing source", in.Ret)
	}
	_, in2 := funcNamed(t, f, "inner2")
	if len(in2.Ret.Params) != 0 || !in2.Ret.Weak {
		t.Errorf("inner2.Ret = %+v, an enclosing parameter degrades to weak", in2.Ret)
	}
}

func TestFactsPy_ConstantHelperIsConst(t *testing.T) {
	f := pyFacts(t, "def table():\n    return 'a'\n\ndef f(a):\n    x = table()\n    return x\n")
	_, fn := funcNamed(t, f, "f")
	if !fn.Ret.Const {
		t.Errorf("f.Ret = %+v, want const (single-def constant-returning helper)", fn.Ret)
	}
}

func TestFactsPy_Dynamic(t *testing.T) {
	cases := map[string]bool{
		"x = getattr(mod, name)()\n":                           true,
		"x = getattr(mod, 'lit')\n":                            false,
		"import importlib\nm = importlib.import_module('a')\n": true,
		"m = __import__('a')\n":                                true,
		"g = globals()['x']\n":                                 true,
		"x = 1\n":                                              false,
	}
	for src, want := range cases {
		if got := pyFacts(t, src).Dynamic; got != want {
			t.Errorf("%q Dynamic = %v want %v", src, got, want)
		}
	}
}

func TestFactsPy_ValueRefsVariadicDecorators(t *testing.T) {
	f := pyFacts(t, `@classmethod
def f(cls, a, *args, **kw):
    register(handler)
    d = {"k": other}
    return cb
`)
	_, fn := funcNamed(t, f, "f")
	if !fn.Variadic || !fn.ClassMethod {
		t.Errorf("f = %+v", fn)
	}
	got := map[string]bool{}
	for _, v := range f.ValueRefs {
		got[v] = true
	}
	for _, w := range []string{"handler", "other", "cb"} {
		if !got[w] {
			t.Errorf("ValueRefs missing %q: %v", w, f.ValueRefs)
		}
	}
	if got["register"] {
		t.Error("a callee is not a value reference")
	}
}

func TestFactsPy_ReceiverCallAndSpread(t *testing.T) {
	f := pyFacts(t, "def f(a):\n    make(a).run(*a)\n")
	_, run := callNamed(t, f, "make(a).run")
	if run.RecvCall < 0 || f.Calls[run.RecvCall].Callee != "make" || !run.Spread {
		t.Errorf("run = %+v", run)
	}
}

func TestFactsPy_FastAPIDependsDefault(t *testing.T) {
	f := pyFacts(t, "def route(svc: Service = Depends(get_service)):\n    return svc.find(1)\n")
	_, fn := funcNamed(t, f, "route")
	if fn.ParamTypes[0] != "Service" || fn.ParamDefaults[0] != "Depends(get_service)" {
		t.Errorf("route = %+v", fn)
	}
}

func TestFactsPy_FrameworkEntry(t *testing.T) {
	src := "from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/x/<q>')\ndef view(q):\n    return q\n\ndef helper(z):\n    return z\n"
	f, _, err := pyp.NewIRBuilder().Build("m.py", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	f.Frameworks = fwdetect.HighHits(fwdetect.New([]string{"m.py"}).Detect("m.py", core.LangPython, []byte(src)))
	facts := extract(t, f, nil)
	if len(facts.HighFrameworks) == 0 {
		t.Fatal("expected a detected framework")
	}
	_, view := funcNamed(t, facts, "view")
	if view.Entry[0] == xfile.Bottom {
		t.Errorf("route handler parameter must be a framework entry: %+v", view.Entry)
	}
	if !view.Ret.Source && !view.Ret.Weak {
		t.Errorf("view.Ret = %+v, want the entry parameter's taint", view.Ret)
	}
	_, helper := funcNamed(t, facts, "helper")
	if helper.Entry[0] != xfile.Bottom || !reflect.DeepEqual(helper.Ret.Params, ints(0)) {
		t.Errorf("helper = %+v", helper)
	}
}

func TestFactsPy_SourceBesideCall(t *testing.T) {
	f := pyFacts(t, "def f():\n    x = clean(1) + request.args['q']\n    return x\n")
	_, fn := funcNamed(t, f, "f")
	if !fn.Ret.Source {
		t.Errorf("a call-free source operand next to a call must still be a source: %+v", fn.Ret)
	}
}
