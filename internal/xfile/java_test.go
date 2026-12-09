package xfile

import (
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// jfile builds Java FileFacts; classes carry method indices into funcs.
func jfile(path, pkg string, imports []Import, classes []Class, funcs []Func, calls []CallSite) *FileFacts {
	return &FileFacts{Path: path, Lang: core.LangJava, Package: pkg, Imports: imports,
		Classes: classes, Funcs: funcs, Calls: calls}
}

func jm(name, class string, params ...string) Func {
	return Func{ID: name, Name: name, Class: class, Params: params,
		Ret: Dep{Params: []int{0}}}
}

func jcall(fn int, callee, recv, name string, nargs int) CallSite {
	return CallSite{Func: fn, Callee: callee, Recv: recv, Name: name, RecvCall: -1, Args: make([]Dep, nargs)}
}

func targetsOf(r *Resolution, file, call int) []FuncRef { return r.Targets[CallRef{file, call}] }

func idx(t *testing.T, x *ProjectIndex, path string) int {
	t.Helper()
	_, i, ok := x.File(path)
	if !ok {
		t.Fatalf("no file %s", path)
	}
	return i
}

func TestJavaStaticUtilAcrossPackages(t *testing.T) {
	util := jfile("com/u/Util.java", "com.u", nil,
		[]Class{{Name: "Util", Methods: []int{0}}}, []Func{jm("clean", "Util", "s")}, nil)
	web := jfile("com/w/Web.java", "com.w", []Import{{Local: "Util", Imported: "Util", Source: "com.u.Util", Kind: "single"}},
		[]Class{{Name: "Web", Methods: []int{0}}}, []Func{jm("doGet", "Web", "req")},
		[]CallSite{jcall(0, "Util.clean", "Util", "clean", 1), jcall(0, "Other.x", "Other", "x", 1)})
	x := NewIndex("", []*FileFacts{web, util})
	r := ResolveAll(x)
	w, u := idx(t, x, "com/w/Web.java"), idx(t, x, "com/u/Util.java")
	if got := targetsOf(r, w, 0); !reflect.DeepEqual(got, []FuncRef{{u, 0}}) {
		t.Fatalf("Util.clean: %v", got)
	}
	if !r.External[CallRef{w, 1}] || len(targetsOf(r, w, 1)) != 0 {
		t.Fatalf("Other.x should be external: %+v", r.External)
	}
}

func TestJavaWildcardImportAndAmbiguity(t *testing.T) {
	a := jfile("a/Helper.java", "a", nil, []Class{{Name: "Helper", Methods: []int{0}}}, []Func{jm("f", "Helper", "x")}, nil)
	b := jfile("b/Helper.java", "b", nil, []Class{{Name: "Helper", Methods: []int{0}}}, []Func{jm("f", "Helper", "x")}, nil)
	c := jfile("c/Helper.java", "c", nil, []Class{{Name: "Only", Methods: []int{0}}}, []Func{jm("g", "Only", "x")}, nil)
	one := jfile("m/One.java", "m", []Import{{Local: "*", Imported: "*", Source: "c", Kind: "ondemand"}},
		[]Class{{Name: "One", Methods: []int{0}}}, []Func{jm("run", "One")},
		[]CallSite{jcall(0, "Only.g", "Only", "g", 1)})
	two := jfile("m/Two.java", "m", []Import{{Local: "*", Source: "a", Kind: "ondemand"}, {Local: "*", Source: "b", Kind: "ondemand"}},
		[]Class{{Name: "Two", Methods: []int{0}}}, []Func{jm("run", "Two")},
		[]CallSite{jcall(0, "Helper.f", "Helper", "f", 1)})
	x := NewIndex("", []*FileFacts{a, b, c, one, two})
	r := ResolveAll(x)
	if len(targetsOf(r, idx(t, x, "m/One.java"), 0)) != 1 {
		t.Fatal("on-demand import should resolve Only.g")
	}
	k := CallRef{idx(t, x, "m/Two.java"), 0}
	if len(r.Targets[k]) != 0 || r.External[k] {
		t.Fatalf("name in two on-demand packages must stay unresolved, not external: %v %v", r.Targets[k], r.External[k])
	}
}

func TestJavaSamePackageBeatsOnDemandAndNested(t *testing.T) {
	same := jfile("p/Dao.java", "p", nil, []Class{{Name: "Dao", Methods: []int{0}}}, []Func{jm("q", "Dao", "s")}, nil)
	other := jfile("o/Dao.java", "o", nil, []Class{{Name: "Dao", Methods: []int{0}}}, []Func{jm("q", "Dao", "s")}, nil)
	svc := jfile("p/Svc.java", "p", []Import{{Local: "*", Source: "o", Kind: "ondemand"}},
		[]Class{{Name: "Svc", Methods: []int{0}}, {Name: "Svc.Dao", Methods: []int{1}}},
		[]Func{jm("run", "Svc"), jm("q", "Svc.Dao", "s")},
		[]CallSite{jcall(0, "Dao.q", "Dao", "q", 1)})
	x := NewIndex("", []*FileFacts{same, other, svc})
	r := ResolveAll(x)
	s := idx(t, x, "p/Svc.java")
	if got := targetsOf(r, s, 0); !reflect.DeepEqual(got, []FuncRef{{s, 1}}) {
		t.Fatalf("nested type must win: %v", got)
	}
}

func TestJavaFieldNewPreferredOverInterfaceAndInjection(t *testing.T) {
	iface := jfile("d/UserDao.java", "d", nil, []Class{{Name: "UserDao", Interface: true, Methods: []int{0}}},
		[]Func{{Name: "find", Class: "UserDao", Params: []string{"id"}}}, nil)
	impl := jfile("d/UserDaoImpl.java", "d", nil,
		[]Class{{Name: "UserDaoImpl", Implements: []string{"UserDao"}, Methods: []int{0}}}, []Func{jm("find", "UserDaoImpl", "id")}, nil)
	svc := jfile("s/Svc.java", "s",
		[]Import{{Local: "UserDao", Source: "d.UserDao", Kind: "single"}},
		[]Class{{Name: "Svc", Methods: []int{0, 1}, Fields: []Binding{{Name: "dao", TypeExpr: "UserDao", FromCall: -1, FromParam: -1}}}},
		[]Func{
			{Name: "Svc", Class: "Svc", Params: []string{"dao"}, ParamTypes: []string{"UserDao"},
				ThisFields: []Binding{{Name: "dao", FromParam: 0, FromCall: -1}}},
			{Name: "get", Class: "Svc", Params: []string{"id"}, Ret: Dep{Calls: []int{0}}},
		},
		[]CallSite{jcall(1, "dao.find", "dao", "find", 1), jcall(1, "this.dao.find", "this.dao", "find", 1)})
	x := NewIndex("", []*FileFacts{iface, impl, svc})
	r := ResolveAll(x)
	s, im := idx(t, x, "s/Svc.java"), idx(t, x, "d/UserDaoImpl.java")
	for c := 0; c < 2; c++ {
		if got := targetsOf(r, s, c); !reflect.DeepEqual(got, []FuncRef{{im, 0}}) {
			t.Fatalf("call %d should reach the single implementer: %v", c, got)
		}
	}
}

func TestJavaTwoImplementersUnresolved(t *testing.T) {
	iface := jfile("d/I.java", "d", nil, []Class{{Name: "I", Interface: true, Methods: []int{0}}}, []Func{{Name: "f", Params: []string{"a"}}}, nil)
	a := jfile("d/A.java", "d", nil, []Class{{Name: "A", Implements: []string{"I"}, Methods: []int{0}}}, []Func{jm("f", "A", "a")}, nil)
	b := jfile("d/B.java", "d", nil, []Class{{Name: "B", Implements: []string{"I"}, Methods: []int{0}}}, []Func{jm("f", "B", "a")}, nil)
	use := jfile("d/U.java", "d", nil, []Class{{Name: "U", Methods: []int{0}}},
		[]Func{{Name: "run", Class: "U", Params: []string{"i"}, ParamTypes: []string{"I"}}},
		[]CallSite{jcall(0, "i.f", "i", "f", 1)})
	x := NewIndex("", []*FileFacts{iface, a, b, use})
	r := ResolveAll(x)
	k := CallRef{idx(t, x, "d/U.java"), 0}
	if len(r.Targets[k]) != 0 || r.External[k] {
		t.Fatal("two implementers must stay unresolved")
	}
}

func TestJavaInheritedMethodAndSuper(t *testing.T) {
	base := jfile("b/Base.java", "b", nil, []Class{{Name: "Base", Methods: []int{0}}}, []Func{jm("exec", "Base", "q")}, nil)
	child := jfile("c/Child.java", "c", []Import{{Local: "Base", Source: "b.Base", Kind: "single"}},
		[]Class{{Name: "Child", Bases: []string{"Base", "ext.Missing"}, Methods: []int{0}}},
		[]Func{jm("run", "Child", "x")},
		[]CallSite{jcall(0, "exec", "", "exec", 1), jcall(0, "super.exec", "super", "exec", 1), jcall(0, "this.exec", "this", "exec", 1)})
	x := NewIndex("", []*FileFacts{base, child})
	r := ResolveAll(x)
	c, b := idx(t, x, "c/Child.java"), idx(t, x, "b/Base.java")
	for i := 0; i < 3; i++ {
		if got := targetsOf(r, c, i); !reflect.DeepEqual(got, []FuncRef{{b, 0}}) {
			t.Fatalf("call %d: %v", i, got)
		}
	}
	if got := r.Ancestors[ClassRef{c, 0}]; !reflect.DeepEqual(got, []ClassRef{{b, 0}}) {
		t.Fatalf("ancestors %v", got)
	}
	if got := r.ExternalBases[ClassRef{c, 0}]; !reflect.DeepEqual(got, []string{"Base", "ext.Missing"}[1:]) {
		t.Fatalf("external bases %v", got)
	}
}

func TestJavaAbstractMethodNotATarget(t *testing.T) {
	abs := jfile("a/Abs.java", "a", nil, []Class{{Name: "Abs", Methods: []int{0}}},
		[]Func{{Name: "load", Class: "Abs", Params: []string{"id"}}}, nil) // no body
	use := jfile("a/U.java", "a", nil, []Class{{Name: "U", Methods: []int{0}}},
		[]Func{{Name: "run", Class: "U", Params: []string{"s"}, ParamTypes: []string{"Abs"}}},
		[]CallSite{jcall(0, "s.load", "s", "load", 1)})
	x := NewIndex("", []*FileFacts{abs, use})
	if r := ResolveAll(x); len(r.Targets) != 0 {
		t.Fatalf("abstract method must not be a target: %v", r.Targets)
	}
}

func TestJavaOverloads(t *testing.T) {
	mk := func(argDep Dep, extraCalls ...CallSite) *ProjectIndex {
		db := jfile("u/Db.java", "u", nil, []Class{{Name: "Db", Methods: []int{0, 1, 2}}},
			[]Func{
				{Name: "find", Class: "Db", Params: []string{"id"}, ParamTypes: []string{"String"}, Ret: Dep{Params: []int{0}}},
				{Name: "find", Class: "Db", Params: []string{"id"}, ParamTypes: []string{"int"}, Ret: Dep{Const: true}},
				{Name: "find", Class: "Db", Params: []string{"a", "b"}, ParamTypes: []string{"String", "String"}, Ret: Dep{Params: []int{0}}},
			}, nil)
		call := jcall(0, "Db.find", "Db", "find", 1)
		call.Args = []Dep{argDep}
		calls := append([]CallSite{call}, extraCalls...)
		web := jfile("w/W.java", "w", []Import{{Local: "Db", Source: "u.Db", Kind: "single"}},
			[]Class{{Name: "W", Methods: []int{0}}},
			[]Func{{Name: "doGet", Class: "W", Params: []string{"s"}, ParamTypes: []string{"String"}}}, calls)
		return NewIndex("", []*FileFacts{db, web})
	}
	// unknown argument type: both same-arity overloads, as a join; the 2-ary one is excluded
	x := mk(Dep{Source: true})
	r := ResolveAll(x)
	w, d := idx(t, x, "w/W.java"), idx(t, x, "u/Db.java")
	if got := targetsOf(r, w, 0); !reflect.DeepEqual(got, []FuncRef{{d, 0}, {d, 1}}) {
		t.Fatalf("join: %v", got)
	}
	// Integer.parseInt result: the int overload only
	x = mk(Dep{Calls: []int{1}}, jcall(0, "Integer.parseInt", "Integer", "parseInt", 1))
	r = ResolveAll(x)
	w, d = idx(t, x, "w/W.java"), idx(t, x, "u/Db.java")
	if got := targetsOf(r, w, 0); !reflect.DeepEqual(got, []FuncRef{{d, 1}}) {
		t.Fatalf("parseInt narrowing: %v", got)
	}
	// String-typed parameter: the String overload only
	x = mk(Dep{Params: []int{0}})
	r = ResolveAll(x)
	w, d = idx(t, x, "w/W.java"), idx(t, x, "u/Db.java")
	if got := targetsOf(r, w, 0); !reflect.DeepEqual(got, []FuncRef{{d, 0}}) {
		t.Fatalf("String param narrowing: %v", got)
	}
}

func TestJavaVarargs(t *testing.T) {
	u := jfile("u/U.java", "u", nil, []Class{{Name: "U", Methods: []int{0}}},
		[]Func{{Name: "fmt", Class: "U", Params: []string{"f", "args"}, Variadic: true, Ret: Dep{Params: []int{0}}}}, nil)
	w := jfile("u/W.java", "u", nil, []Class{{Name: "W", Methods: []int{0}}}, []Func{jm("run", "W")},
		[]CallSite{jcall(0, "U.fmt", "U", "fmt", 1), jcall(0, "U.fmt", "U", "fmt", 4)})
	x := NewIndex("", []*FileFacts{u, w})
	r := ResolveAll(x)
	wi := idx(t, x, "u/W.java")
	if len(targetsOf(r, wi, 0)) != 1 || len(targetsOf(r, wi, 1)) != 1 {
		t.Fatal("varargs arity")
	}
}

func TestJavaStaticImportAndNewAndChain(t *testing.T) {
	u := jfile("u/Util.java", "u", nil, []Class{{Name: "Util", Methods: []int{0}}}, []Func{{
		Name: "make", Class: "Util", Static: true, Ret: Dep{Const: true}, RetType: "Box"}}, nil)
	box := jfile("u/Box.java", "u", nil, []Class{{Name: "Box", Methods: []int{0}}}, []Func{jm("get", "Box", "x")}, nil)
	w := jfile("w/W.java", "w", []Import{
		{Local: "make", Imported: "make", Source: "u.Util.make", Kind: "static"},
		{Local: "Box", Source: "u.Box", Kind: "single"},
		{Local: "StringEscapeUtils", Source: "org.x.StringEscapeUtils", Kind: "single"},
	}, []Class{{Name: "W", Methods: []int{0}}},
		[]Func{{Name: "run", Class: "W", Locals: []Binding{{Name: "b", TypeExpr: "Box", FromCall: -1, FromParam: -1}}}},
		[]CallSite{
			jcall(0, "make", "", "make", 0),           // static import
			{Func: 0, Callee: "Box", Name: "Box", New: true, RecvCall: -1},
			jcall(0, "b.get", "b", "get", 1),          // local typed Box
			{Func: 0, Callee: "make().get", Recv: "make()", Name: "get", RecvCall: 0, Args: make([]Dep, 1)},
			jcall(0, "StringEscapeUtils.escapeHtml4", "StringEscapeUtils", "escapeHtml4", 1),
			{Func: 0, Callee: "resp.getWriter().println", Recv: "resp.getWriter()", Name: "println", RecvCall: 5},
			jcall(0, "resp.getWriter", "resp", "getWriter", 0),
		})
	w.Funcs[0].Params = []string{"resp"}
	w.Funcs[0].ParamTypes = []string{"HttpServletResponse"}
	x := NewIndex("", []*FileFacts{u, box, w})
	r := ResolveAll(x)
	wi, ui, bi := idx(t, x, "w/W.java"), idx(t, x, "u/Util.java"), idx(t, x, "u/Box.java")
	if got := targetsOf(r, wi, 0); !reflect.DeepEqual(got, []FuncRef{{ui, 0}}) {
		t.Fatalf("static import: %v", got)
	}
	if got, ok := r.NewOf[CallRef{wi, 1}]; !ok || got != (ClassRef{bi, 0}) {
		t.Fatalf("new Box: %v", r.NewOf)
	}
	if got := targetsOf(r, wi, 2); !reflect.DeepEqual(got, []FuncRef{{bi, 0}}) {
		t.Fatalf("local typed receiver: %v", got)
	}
	if got := targetsOf(r, wi, 3); !reflect.DeepEqual(got, []FuncRef{{bi, 0}}) {
		t.Fatalf("make().get via RetType: %v", got)
	}
	if !r.External[CallRef{wi, 4}] {
		t.Fatal("imported external escaper must be External")
	}
	if !r.External[CallRef{wi, 5}] || !r.External[CallRef{wi, 6}] {
		t.Fatalf("chained external writer: %v", r.External)
	}
}

func TestJavaDeterministicAndNonJavaIgnored(t *testing.T) {
	py := &FileFacts{Path: "a.py", Lang: core.LangPython}
	u := jfile("u/U.java", "u", nil, []Class{{Name: "U", Methods: []int{0}}}, []Func{jm("f", "U", "a")}, nil)
	w := jfile("u/W.java", "u", nil, []Class{{Name: "W", Methods: []int{0}}}, []Func{jm("run", "W")},
		[]CallSite{jcall(0, "U.f", "U", "f", 1)})
	r1 := ResolveAll(NewIndex("", []*FileFacts{py, u, w}))
	r2 := ResolveAll(NewIndex("", []*FileFacts{w, u, py}))
	if !reflect.DeepEqual(r1, r2) || len(r1.Targets) != 1 {
		t.Fatalf("order dependent or wrong: %v %v", r1.Targets, r2.Targets)
	}
}
