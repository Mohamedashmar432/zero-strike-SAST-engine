package xfile

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func pyFile_(path string) *FileFacts { return &FileFacts{Path: path, Lang: core.LangPython} }

func pyCall(f *FileFacts, fn int, callee string, nargs int) int {
	c := CallSite{Key: callee, Func: fn, Callee: callee, RecvCall: -1}
	for i := len(callee) - 1; i >= 0; i-- {
		if callee[i] == '.' {
			c.Recv, c.Name = callee[:i], callee[i+1:]
			break
		}
	}
	if c.Name == "" {
		c.Name = callee
	}
	for i := 0; i < nargs; i++ {
		c.Args = append(c.Args, Dep{Params: []int{0}})
	}
	f.Calls = append(f.Calls, c)
	return len(f.Calls) - 1
}

func pyResolve(files ...*FileFacts) (*ProjectIndex, *Resolution) {
	x := NewIndex("", files)
	return x, ResolvePython(x)
}

// target returns "file::func shift" of the single resolved target of call ci in file path.
func pyTarget(t *testing.T, x *ProjectIndex, r *Resolution, path string, ci int) (string, int, bool) {
	t.Helper()
	_, fi, ok := x.File(path)
	if !ok {
		t.Fatalf("no file %s", path)
	}
	ts := r.Targets[CallRef{fi, ci}]
	if len(ts) != 1 {
		return "", 0, false
	}
	f := x.Files[ts[0].File]
	return f.Path + "::" + f.Funcs[ts[0].Func].Name, r.ArgShift[CallRef{fi, ci}], true
}

func wantTarget(t *testing.T, x *ProjectIndex, r *Resolution, path string, ci int, want string, shift int) {
	t.Helper()
	got, sh, ok := pyTarget(t, x, r, path, ci)
	if !ok || got != want || sh != shift {
		t.Fatalf("call %d in %s: got %q shift %d ok=%v, want %q shift %d", ci, path, got, sh, ok, want, shift)
	}
}

func wantUnresolved(t *testing.T, x *ProjectIndex, r *Resolution, path string, ci int) {
	t.Helper()
	_, fi, _ := x.File(path)
	cr := CallRef{fi, ci}
	if len(r.Targets[cr]) != 0 || r.External[cr] {
		t.Fatalf("call %d in %s should stay unresolved, got %v ext=%v", ci, path, r.Targets[cr], r.External[cr])
	}
}

func TestPyAbsoluteImportAndAlias(t *testing.T) {
	h := pyFile_("app/helpers.py")
	h.Funcs = []Func{{Name: "run", Params: []string{"q"}}}
	a := pyFile_("app/views.py")
	a.Imports = []Import{
		{Local: "run", Imported: "run", Source: "app.helpers"},
		{Local: "hp", Imported: "", Source: "app.helpers"},
		{Local: "os", Imported: "", Source: "os"},
	}
	a.Funcs = []Func{{Name: "view", Params: []string{"x"}}}
	c0 := pyCall(a, 0, "run", 1)
	c1 := pyCall(a, 0, "hp.run", 1)
	c2 := pyCall(a, 0, "os.system", 1)
	c3 := pyCall(a, 0, "run", 3) // arity mismatch
	x, r := pyResolve(h, a)
	wantTarget(t, x, r, "app/views.py", c0, "app/helpers.py::run", 0)
	wantTarget(t, x, r, "app/views.py", c1, "app/helpers.py::run", 0)
	_, fi, _ := x.File("app/views.py")
	if !r.External[CallRef{fi, c2}] {
		t.Fatal("os.system must be external")
	}
	wantUnresolved(t, x, r, "app/views.py", c3)
}

func TestPyRelativeImport(t *testing.T) {
	h := pyFile_("pkg/sub/util.py")
	h.Funcs = []Func{{Name: "go", Params: []string{"a"}}}
	top := pyFile_("pkg/top.py")
	top.Funcs = []Func{{Name: "t", Params: []string{"a"}}}
	a := pyFile_("pkg/sub/main.py")
	a.Imports = []Import{
		{Local: "go", Imported: "go", Source: ".util"},
		{Local: "t", Imported: "t", Source: "..top"},
		{Local: "bad", Imported: "bad", Source: "...nope"},
	}
	a.Funcs = []Func{{Name: "m", Params: []string{"x"}}}
	c0 := pyCall(a, 0, "go", 1)
	c1 := pyCall(a, 0, "t", 1)
	c2 := pyCall(a, 0, "bad", 1)
	x, r := pyResolve(h, top, a)
	wantTarget(t, x, r, "pkg/sub/main.py", c0, "pkg/sub/util.py::go", 0)
	wantTarget(t, x, r, "pkg/sub/main.py", c1, "pkg/top.py::t", 0)
	wantUnresolved(t, x, r, "pkg/sub/main.py", c2)
}

func TestPyClassConstructorAndMethods(t *testing.T) {
	d := pyFile_("dao.py")
	d.Classes = []Class{{Name: "Dao", Methods: []int{0, 1, 2}}}
	d.Funcs = []Func{
		{Name: "__init__", Class: "Dao", Params: []string{"self", "db"}},
		{Name: "find", Class: "Dao", Params: []string{"self", "name"}},
		{Name: "make", Class: "Dao", Params: []string{"cls", "name"}, ClassMethod: true},
	}
	a := pyFile_("svc.py")
	a.Imports = []Import{{Local: "Dao", Imported: "Dao", Source: "dao"}}
	a.Funcs = []Func{{Name: "f", Params: []string{"n"}, Locals: []Binding{{Name: "d", TypeExpr: "Dao", FromCall: 0, FromParam: -1}}}}
	c0 := pyCall(a, 0, "Dao", 1)
	c1 := pyCall(a, 0, "d.find", 1)
	c2 := pyCall(a, 0, "Dao.make", 1)
	c3 := pyCall(a, 0, "Dao.find", 2) // plain method via class: self passed explicitly
	x, r := pyResolve(d, a)
	wantTarget(t, x, r, "svc.py", c0, "dao.py::__init__", 1)
	_, fi, _ := x.File("svc.py")
	if _, ok := r.NewOf[CallRef{fi, c0}]; !ok {
		t.Fatal("NewOf missing")
	}
	wantTarget(t, x, r, "svc.py", c1, "dao.py::find", 1)
	wantTarget(t, x, r, "svc.py", c2, "dao.py::make", 1)
	wantTarget(t, x, r, "svc.py", c3, "dao.py::find", 0)
}

func TestPyInjectedServiceViaThisField(t *testing.T) {
	repo := pyFile_("repo.py")
	repo.Classes = []Class{{Name: "Repo", Methods: []int{0}}}
	repo.Funcs = []Func{{Name: "q", Class: "Repo", Params: []string{"self", "s"}}}
	svc := pyFile_("svc.py")
	svc.Imports = []Import{{Local: "Repo", Imported: "Repo", Source: "repo"}}
	svc.Classes = []Class{{Name: "Svc", Methods: []int{0, 1}}}
	svc.Funcs = []Func{
		{Name: "__init__", Class: "Svc", Params: []string{"self", "r"}, ParamTypes: []string{"", "Repo"},
			ThisFields: []Binding{{Name: "r", FromParam: 1, FromCall: -1}}},
		{Name: "get", Class: "Svc", Params: []string{"self", "x"}},
	}
	c0 := pyCall(svc, 1, "self.r.q", 1)
	x, r := pyResolve(repo, svc)
	wantTarget(t, x, r, "svc.py", c0, "repo.py::q", 1)
}

func TestPyFactoryRetTypeNeedsRounds(t *testing.T) {
	repo := pyFile_("repo.py")
	repo.Classes = []Class{{Name: "Repo", Methods: []int{0}}}
	repo.Funcs = []Func{
		{Name: "q", Class: "Repo", Params: []string{"self", "s"}},
		{Name: "make_repo", RetType: "Repo"},
	}
	a := pyFile_("a.py")
	a.Imports = []Import{{Local: "make_repo", Imported: "make_repo", Source: "repo"}}
	a.Funcs = []Func{{Name: "f", Locals: []Binding{{Name: "r", FromCall: 1, FromParam: -1}}}}
	// call order: the use of r precedes the factory call in the slice
	c0 := pyCall(a, 0, "r.q", 1)
	_ = pyCall(a, 0, "make_repo", 0)
	x, r := pyResolve(repo, a)
	wantTarget(t, x, r, "a.py", c0, "repo.py::q", 1)
}

func TestPyInheritanceAndSuper(t *testing.T) {
	f := pyFile_("m.py")
	f.Classes = []Class{
		{Name: "Base", Methods: []int{0}},
		{Name: "Mid", Bases: []string{"Base"}, Methods: []int{1}},
		{Name: "Leaf", Bases: []string{"Mid", "Other"}, Methods: []int{2}},
		{Name: "Two", Bases: []string{"Base", "Mid2"}, Methods: []int{3}},
		{Name: "Mid2", Methods: []int{4}},
	}
	f.Funcs = []Func{
		{Name: "run", Class: "Base", Params: []string{"self", "a"}},
		{Name: "other", Class: "Mid", Params: []string{"self"}},
		{Name: "go", Class: "Leaf", Params: []string{"self"}},
		{Name: "go2", Class: "Two", Params: []string{"self"}},
		{Name: "run", Class: "Mid2", Params: []string{"self", "a"}},
	}
	c0 := pyCall(f, 2, "self.run", 1) // Leaf -> Mid -> Base (one external base is fine)
	c1 := pyCall(f, 2, "super().other", 0)
	c2 := pyCall(f, 3, "self.run", 1) // Two: both Base and Mid2 define run, several bases
	x, r := pyResolve(f)
	wantTarget(t, x, r, "m.py", c0, "m.py::run", 1)
	wantTarget(t, x, r, "m.py", c1, "m.py::other", 1)
	wantUnresolved(t, x, r, "m.py", c2)
	if got := r.ExternalBases[ClassRef{0, 2}]; len(got) != 1 || got[0] != "Other" {
		t.Fatalf("ExternalBases = %v", got)
	}
	if got := r.Ancestors[ClassRef{0, 2}]; len(got) != 2 {
		t.Fatalf("Ancestors = %v", got)
	}
}

func TestPyDecoratorsAndAmbiguity(t *testing.T) {
	h := pyFile_("h.py")
	h.Funcs = []Func{
		{Name: "plain", Params: []string{"a"}, Decorators: []string{"functools.lru_cache(maxsize=1)"}},
		{Name: "wrapped", Params: []string{"a"}, Decorators: []string{"my_deco"}},
		{Name: "routed", Params: []string{"a"}, Decorators: []string{"app.route('/x')"}},
	}
	a := pyFile_("a.py")
	a.Imports = []Import{{Local: "*", Imported: "*", Source: "h"}}
	a.Funcs = []Func{{Name: "f"}}
	c0 := pyCall(a, 0, "plain", 1)
	c1 := pyCall(a, 0, "wrapped", 1)
	c2 := pyCall(a, 0, "routed", 1)
	x, r := pyResolve(h, a)
	wantTarget(t, x, r, "a.py", c0, "h.py::plain", 0)
	wantUnresolved(t, x, r, "a.py", c1)
	wantTarget(t, x, r, "a.py", c2, "h.py::routed", 0)

	// two candidate files for one module name: unresolved, not external
	m1, m2 := pyFile_("util.py"), pyFile_("src/util.py")
	m1.Funcs = []Func{{Name: "u", Params: []string{"a"}}}
	m2.Funcs = []Func{{Name: "u", Params: []string{"a"}}}
	b := pyFile_("b.py")
	b.Imports = []Import{{Local: "u", Imported: "u", Source: "util"}}
	b.Funcs = []Func{{Name: "g"}}
	cb := pyCall(b, 0, "u", 1)
	x, r = pyResolve(m1, m2, b)
	wantUnresolved(t, x, r, "b.py", cb)
}

func TestPyStarImportAllNames(t *testing.T) {
	h := pyFile_("h.py")
	h.Funcs = []Func{{Name: "pub", Params: []string{"a"}}, {Name: "_priv", Params: []string{"a"}}, {Name: "hidden", Params: []string{"a"}}}
	h.HasAll, h.AllNames = true, []string{"pub"}
	g := pyFile_("g.py")
	g.Funcs = []Func{{Name: "pub2", Params: []string{"a"}}, {Name: "_p", Params: []string{"a"}}}
	a := pyFile_("a.py")
	a.Imports = []Import{{Local: "*", Imported: "*", Source: "h"}, {Local: "*", Imported: "*", Source: "g"}}
	a.Funcs = []Func{{Name: "f"}}
	c0 := pyCall(a, 0, "pub", 1)
	c1 := pyCall(a, 0, "hidden", 1)
	c2 := pyCall(a, 0, "pub2", 1)
	c3 := pyCall(a, 0, "_p", 1)
	x, r := pyResolve(h, g, a)
	wantTarget(t, x, r, "a.py", c0, "h.py::pub", 0)
	wantUnresolved(t, x, r, "a.py", c1)
	wantTarget(t, x, r, "a.py", c2, "g.py::pub2", 0)
	wantUnresolved(t, x, r, "a.py", c3)
}

func TestPyDependsAndShadowing(t *testing.T) {
	svc := pyFile_("svc.py")
	svc.Classes = []Class{{Name: "Svc", Methods: []int{0}}}
	svc.Funcs = []Func{
		{Name: "do", Class: "Svc", Params: []string{"self", "v"}},
		{Name: "get_svc", RetType: "Svc"},
	}
	api := pyFile_("api.py")
	api.Imports = []Import{{Local: "get_svc", Imported: "get_svc", Source: "svc"}, {Local: "helper", Imported: "do", Source: "svc"}}
	api.Funcs = []Func{{Name: "ep", Params: []string{"s", "helper"}, ParamDefaults: []string{"Depends(get_svc)", ""}}}
	c0 := pyCall(api, 0, "s.do", 1)
	c1 := pyCall(api, 0, "helper", 1) // parameter shadows the import
	x, r := pyResolve(svc, api)
	wantTarget(t, x, r, "api.py", c0, "svc.py::do", 1)
	wantUnresolved(t, x, r, "api.py", c1)
}

func TestPyPackageInitAndSubmodule(t *testing.T) {
	init := pyFile_("pkg/__init__.py")
	init.Imports = []Import{{Local: "go", Imported: "go", Source: ".impl"}}
	impl := pyFile_("pkg/impl.py")
	impl.Funcs = []Func{{Name: "go", Params: []string{"a"}}}
	a := pyFile_("main.py")
	a.Imports = []Import{{Local: "pkg", Imported: "", Source: "pkg"}, {Local: "impl", Imported: "impl", Source: "pkg"}}
	a.Funcs = []Func{{Name: "f"}}
	c0 := pyCall(a, 0, "pkg.go", 1)  // re-export through __init__
	c1 := pyCall(a, 0, "impl.go", 1) // from pkg import impl (submodule)
	x, r := pyResolve(init, impl, a)
	wantTarget(t, x, r, "main.py", c0, "pkg/impl.py::go", 0)
	wantTarget(t, x, r, "main.py", c1, "pkg/impl.py::go", 0)
}

func TestPyDeterministicAndNonPythonIgnored(t *testing.T) {
	h := pyFile_("h.py")
	h.Funcs = []Func{{Name: "run", Params: []string{"a"}}}
	js := &FileFacts{Path: "x.js", Lang: core.LangJavaScript}
	a := pyFile_("a.py")
	a.Imports = []Import{{Local: "run", Imported: "run", Source: "h"}}
	a.Funcs = []Func{{Name: "f"}}
	pyCall(a, 0, "run", 1)
	_, r1 := pyResolve(h, js, a)
	_, r2 := pyResolve(a, js, h)
	if len(r1.Targets) != 1 || len(r2.Targets) != 1 {
		t.Fatalf("targets %d %d", len(r1.Targets), len(r2.Targets))
	}
	x := NewIndex("", []*FileFacts{h, js, a})
	if all := ResolveAll(x); len(all.Targets) < 1 {
		t.Fatal("ResolveAll did not run the Python resolver")
	}
}
