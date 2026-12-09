package xfile

import (
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func jsFile(path string) *FileFacts {
	lang := core.LangJavaScript
	if len(path) > 3 && (path[len(path)-3:] == ".ts" || path[len(path)-4:] == ".tsx") {
		lang = core.LangTypeScript
	}
	return &FileFacts{Path: path, Lang: lang}
}

// target returns the "file::func" ids the call resolved to.
func targetIDs(x *ProjectIndex, r *Resolution, file string, call int) []string {
	_, fi, _ := x.File(file)
	var out []string
	for _, t := range r.Targets[CallRef{fi, call}] {
		out = append(out, x.Files[t.File].Funcs[t.Func].ID)
	}
	return out
}

func isExternal(x *ProjectIndex, r *Resolution, file string, call int) bool {
	_, fi, _ := x.File(file)
	return r.External[CallRef{fi, call}]
}

func fn(file, class, name string) Func {
	id := file + "::" + name
	if class != "" {
		id = file + "::" + class + "." + name
	}
	return Func{ID: id, Name: name, Class: class, Key: id}
}

func run(files []*FileFacts, cfg map[string]string) (*ProjectIndex, *Resolution) {
	for _, f := range files {
		f.Finalize()
	}
	x := NewIndex("/r", files)
	if cfg != nil {
		x.ConfigFiles = map[string][]byte{}
		for k, v := range cfg {
			x.ConfigFiles[k] = []byte(v)
		}
	}
	return x, resolveJSTS(x)
}

func TestJSRelativeProbeAndDestructuredRequire(t *testing.T) {
	lib := jsFile("lib/util/index.js")
	lib.Funcs = []Func{fn(lib.Path, "", "run")}
	lib.Exports = []Export{{Name: "run", Local: "run"}}
	app := jsFile("app.js")
	app.Imports = []Import{{Local: "run", Imported: "run", Source: "./lib/util", Kind: "require"}}
	app.Funcs = []Func{fn(app.Path, "", "handler")}
	app.Calls = []CallSite{{Func: 0, Callee: "run", Name: "run", RecvCall: -1}}
	x, r := run([]*FileFacts{lib, app}, nil)
	if got := targetIDs(x, r, "app.js", 0); !reflect.DeepEqual(got, []string{"lib/util/index.js::run"}) {
		t.Fatalf("got %v", got)
	}
}

func TestJSNamespaceRequireModuleExportsObject(t *testing.T) {
	lib := jsFile("lib.js")
	lib.Funcs = []Func{fn(lib.Path, "", "run")}
	lib.Exports = []Export{{Name: "run", Local: "run"}}
	app := jsFile("app.js")
	app.Imports = []Import{{Local: "lib", Imported: "", Source: "./lib", Kind: "require"}}
	app.Calls = []CallSite{{Func: -1, Callee: "lib.run", Recv: "lib", Name: "run", RecvCall: -1}}
	x, r := run([]*FileFacts{lib, app}, nil)
	if got := targetIDs(x, r, "app.js", 0); !reflect.DeepEqual(got, []string{"lib.js::run"}) {
		t.Fatalf("got %v", got)
	}
}

func TestJSModuleExportsFunctionAndInterop(t *testing.T) {
	lib := jsFile("lib.js")
	lib.Funcs = []Func{fn(lib.Path, "", "<default>")}
	lib.Exports = []Export{{Name: "=", Local: "<default>"}}
	a := jsFile("a.js")
	a.Imports = []Import{{Local: "go", Imported: "", Source: "./lib", Kind: "require"}}
	a.Calls = []CallSite{{Func: -1, Callee: "go", Name: "go", RecvCall: -1}}
	b := jsFile("b.js") // ES default import of a CJS module gets module.exports
	b.Imports = []Import{{Local: "go", Imported: "default", Source: "./lib", Kind: "es"}}
	b.Calls = []CallSite{{Func: -1, Callee: "go", Name: "go", RecvCall: -1}}
	x, r := run([]*FileFacts{lib, a, b}, nil)
	for _, f := range []string{"a.js", "b.js"} {
		if got := targetIDs(x, r, f, 0); !reflect.DeepEqual(got, []string{"lib.js::<default>"}) {
			t.Fatalf("%s: got %v", f, got)
		}
	}
}

func TestJSDefaultClassStatic(t *testing.T) {
	lib := jsFile("svc.js")
	st := fn(lib.Path, "Svc", "run")
	st.Static = true
	lib.Funcs = []Func{st}
	lib.Classes = []Class{{Name: "Svc", Methods: []int{0}}}
	lib.Exports = []Export{{Name: "default", Local: "Svc"}}
	app := jsFile("app.js")
	app.Imports = []Import{{Local: "Svc", Imported: "default", Source: "./svc", Kind: "es"}}
	app.Calls = []CallSite{{Func: -1, Callee: "Svc.run", Recv: "Svc", Name: "run", RecvCall: -1}}
	x, r := run([]*FileFacts{lib, app}, nil)
	if got := targetIDs(x, r, "app.js", 0); !reflect.DeepEqual(got, []string{"svc.js::Svc.run"}) {
		t.Fatalf("got %v", got)
	}
}

func TestJSCtorFunctionDAO(t *testing.T) {
	dao := jsFile("lib/dao.js")
	dao.Funcs = []Func{fn(dao.Path, "", "RunDao"), fn(dao.Path, "RunDao", "run")}
	dao.Classes = []Class{{Name: "RunDao", CtorFunc: true, Methods: []int{1}}}
	dao.Exports = []Export{{Name: "=", Local: "RunDao"}}
	app := jsFile("app.js")
	app.Imports = []Import{{Local: "RunDao", Imported: "", Source: "./lib/dao", Kind: "require"}}
	app.Funcs = []Func{{ID: "app.js::h", Name: "h", Locals: []Binding{{Name: "dao", TypeExpr: "RunDao", FromCall: 0, FromParam: -1}}}}
	app.Calls = []CallSite{
		{Func: 0, Callee: "RunDao", Name: "RunDao", New: true, RecvCall: -1},
		{Func: 0, Callee: "dao.run", Recv: "dao", Name: "run", RecvCall: -1},
	}
	x, r := run([]*FileFacts{dao, app}, nil)
	_, ai, _ := x.File("app.js")
	if _, ok := r.NewOf[CallRef{ai, 0}]; !ok {
		t.Fatal("NewOf missing")
	}
	if got := targetIDs(x, r, "app.js", 0); !reflect.DeepEqual(got, []string{"lib/dao.js::RunDao"}) {
		t.Fatalf("ctor: %v", got)
	}
	if got := targetIDs(x, r, "app.js", 1); !reflect.DeepEqual(got, []string{"lib/dao.js::RunDao.run"}) {
		t.Fatalf("method: %v", got)
	}
}

func TestJSFactoryRetTypeAndModuleBinding(t *testing.T) {
	repo := jsFile("repo.js")
	f1 := fn(repo.Path, "", "createRepo")
	f1.RetType = "Repo"
	repo.Funcs = []Func{f1, fn(repo.Path, "Repo", "find")}
	repo.Classes = []Class{{Name: "Repo", Methods: []int{1}}}
	repo.Exports = []Export{{Name: "createRepo", Local: "createRepo"}, {Name: "Repo", Local: "Repo"}}
	app := jsFile("app.js")
	app.Imports = []Import{{Local: "createRepo", Imported: "createRepo", Source: "./repo", Kind: "require"}}
	app.ModuleBindings = []Binding{{Name: "repo", FromCall: 0, FromParam: -1}}
	app.Calls = []CallSite{
		{Func: -1, Callee: "createRepo", Name: "createRepo", RecvCall: -1},
		{Func: -1, Callee: "repo.find", Recv: "repo", Name: "find", RecvCall: -1},
		{Func: -1, Callee: "createRepo().find", Recv: "createRepo()", Name: "find", RecvCall: 0},
	}
	x, r := run([]*FileFacts{repo, app}, nil)
	if got := targetIDs(x, r, "app.js", 1); !reflect.DeepEqual(got, []string{"repo.js::Repo.find"}) {
		t.Fatalf("module binding: %v", got)
	}
	if got := targetIDs(x, r, "app.js", 2); !reflect.DeepEqual(got, []string{"repo.js::Repo.find"}) {
		t.Fatalf("RecvCall: %v", got)
	}
}

func TestJSThisFieldAndNestParamProperty(t *testing.T) {
	dao := jsFile("dao.ts")
	dao.Funcs = []Func{fn(dao.Path, "UserDao", "find")}
	dao.Classes = []Class{{Name: "UserDao", Methods: []int{0}}}
	dao.Exports = []Export{{Name: "UserDao", Local: "UserDao"}}

	iface := jsFile("iface.ts")
	iface.Classes = []Class{{Name: "IUserSvc", Interface: true}}
	iface.Exports = []Export{{Name: "IUserSvc", Local: "IUserSvc"}}

	svc := jsFile("svc.ts")
	svc.Imports = []Import{
		{Local: "UserDao", Imported: "UserDao", Source: "./dao", Kind: "es"},
		{Local: "IUserSvc", Imported: "IUserSvc", Source: "./iface", Kind: "es"},
	}
	ctor := fn(svc.Path, "UserSvc", "constructor")
	ctor.Params, ctor.ParamTypes = []string{"dao"}, []string{"UserDao"}
	mget := fn(svc.Path, "UserSvc", "get")
	mset := fn(svc.Path, "UserSvc", "init")
	mset.ThisFields = []Binding{{Name: "dao2", FromParam: -1, FromCall: 0}}
	svc.Funcs = []Func{ctor, mget, mset}
	svc.Classes = []Class{{
		Name: "UserSvc", Implements: []string{"IUserSvc"}, Methods: []int{0, 1, 2},
		Fields: []Binding{{Name: "dao", TypeExpr: "UserDao", FromCall: -1, FromParam: -1}},
	}}
	svc.Calls = []CallSite{
		{Func: 2, Callee: "UserDao", Name: "UserDao", New: true, RecvCall: -1},
		{Func: 1, Callee: "this.dao.find", Recv: "this.dao", Name: "find", RecvCall: -1},
		{Func: 1, Callee: "this.dao2.find", Recv: "this.dao2", Name: "find", RecvCall: -1},
	}
	svc.Exports = []Export{{Name: "UserSvc", Local: "UserSvc"}}

	ctl := jsFile("ctl.ts")
	ctl.Imports = []Import{{Local: "IUserSvc", Imported: "IUserSvc", Source: "./iface", Kind: "es"}}
	h := fn(ctl.Path, "Ctl", "get")
	h.Params, h.ParamTypes = []string{"q"}, []string{"string"}
	ctl.Funcs = []Func{h}
	ctl.Classes = []Class{{Name: "Ctl", Methods: []int{0}, Fields: []Binding{{Name: "svc", TypeExpr: "IUserSvc", FromCall: -1, FromParam: -1}}}}
	ctl.Calls = []CallSite{{Func: 0, Callee: "this.svc.get", Recv: "this.svc", Name: "get", RecvCall: -1}}

	x, r := run([]*FileFacts{dao, iface, svc, ctl}, nil)
	if got := targetIDs(x, r, "svc.ts", 1); !reflect.DeepEqual(got, []string{"dao.ts::UserDao.find"}) {
		t.Fatalf("param property: %v", got)
	}
	if got := targetIDs(x, r, "svc.ts", 2); !reflect.DeepEqual(got, []string{"dao.ts::UserDao.find"}) {
		t.Fatalf("this.x = new X(): %v", got)
	}
	// interface with exactly one implementation resolves through it
	if got := targetIDs(x, r, "ctl.ts", 0); !reflect.DeepEqual(got, []string{"svc.ts::UserSvc.get"}) {
		t.Fatalf("interface single impl: %v", got)
	}
}

func TestJSInterfaceTwoImplsUnresolved(t *testing.T) {
	m := jsFile("m.ts")
	m.Classes = []Class{
		{Name: "I", Interface: true},
		{Name: "A", Implements: []string{"I"}, Methods: []int{0}},
		{Name: "B", Implements: []string{"I"}, Methods: []int{1}},
		{Name: "C", Methods: []int{2}, Fields: []Binding{{Name: "i", TypeExpr: "I", FromCall: -1, FromParam: -1}}},
	}
	m.Funcs = []Func{fn(m.Path, "A", "go"), fn(m.Path, "B", "go"), fn(m.Path, "C", "x")}
	m.Calls = []CallSite{{Func: 2, Callee: "this.i.go", Recv: "this.i", Name: "go", RecvCall: -1}}
	x, r := run([]*FileFacts{m}, nil)
	if got := targetIDs(x, r, "m.ts", 0); len(got) != 0 || isExternal(x, r, "m.ts", 0) {
		t.Fatalf("expected unresolved, got %v", got)
	}
}

func TestJSThisSuperAndAncestors(t *testing.T) {
	m := jsFile("m.js")
	base := fn(m.Path, "Base", "helper")
	sub := fn(m.Path, "Sub", "go")
	over := fn(m.Path, "Sub", "helper")
	m.Funcs = []Func{base, sub, over}
	m.Classes = []Class{
		{Name: "Base", Methods: []int{0}},
		{Name: "Sub", Bases: []string{"Base", "Component"}, Methods: []int{1}},
	}
	m.Classes[1].Methods = []int{1}
	m.Calls = []CallSite{
		{Func: 1, Callee: "this.helper", Recv: "this", Name: "helper", RecvCall: -1},
		{Func: 1, Callee: "super.helper", Recv: "super", Name: "helper", RecvCall: -1},
	}
	_ = over
	x, r := run([]*FileFacts{m}, nil)
	for i := 0; i < 2; i++ {
		if got := targetIDs(x, r, "m.js", i); !reflect.DeepEqual(got, []string{"m.js::Base.helper"}) {
			t.Fatalf("call %d: %v", i, got)
		}
	}
	_, fi, _ := x.File("m.js")
	if got := r.Ancestors[ClassRef{fi, 1}]; !reflect.DeepEqual(got, []ClassRef{{fi, 0}}) {
		t.Fatalf("ancestors %v", got)
	}
	if got := r.ExternalBases[ClassRef{fi, 1}]; !reflect.DeepEqual(got, []string{"Component"}) {
		t.Fatalf("external bases %v", got)
	}
}

func TestJSBarrelWithCycleAndTsconfigPaths(t *testing.T) {
	run1 := jsFile("src/lib/run.ts")
	run1.Funcs = []Func{fn(run1.Path, "", "runSvc")}
	run1.Exports = []Export{{Name: "runSvc", Local: "runSvc"}}
	idx := jsFile("src/lib/index.ts")
	idx.Exports = []Export{{Name: "*", Local: "*", From: "./run"}, {Name: "*", Local: "*", From: "./util"}}
	util := jsFile("src/lib/util.ts")
	util.Imports = []Import{{Local: "runSvc", Imported: "runSvc", Source: "./index", Kind: "es"}}
	util.Exports = []Export{{Name: "*", Local: "*", From: "./index"}} // cycle: util -> index -> util
	app := jsFile("src/app.ts")
	app.Imports = []Import{{Local: "runSvc", Imported: "runSvc", Source: "@lib", Kind: "es"}}
	app.Calls = []CallSite{{Func: -1, Callee: "runSvc", Name: "runSvc", RecvCall: -1}}
	cfg := map[string]string{"tsconfig.json": `{
	  // comment
	  "compilerOptions": { "baseUrl": ".", /* c */ "paths": { "@lib": ["src/lib/index"], "@lib/*": ["src/lib/*"], }, },
	}`}
	x, r := run([]*FileFacts{run1, idx, util, app}, cfg)
	if got := targetIDs(x, r, "src/app.ts", 0); !reflect.DeepEqual(got, []string{"src/lib/run.ts::runSvc"}) {
		t.Fatalf("barrel+paths: %v", got)
	}
	// a name that only the cycle could provide stays unresolved and terminates
	util.Calls = nil
	app2 := jsFile("src/app2.ts")
	app2.Imports = []Import{{Local: "nope", Imported: "nope", Source: "./lib", Kind: "es"}}
	app2.Calls = []CallSite{{Func: -1, Callee: "nope", Name: "nope", RecvCall: -1}}
	x, r = run([]*FileFacts{run1, idx, util, app2}, cfg)
	if got := targetIDs(x, r, "src/app2.ts", 0); len(got) != 0 {
		t.Fatalf("cycle should not resolve: %v", got)
	}
}

func TestJSSpecifierResolution(t *testing.T) {
	a := jsFile("pkgs/core/src/a.ts")
	b := jsFile("pkgs/core/src/b.ts")
	c := jsFile("pkgs/core/src/c.tsx")
	main := jsFile("libs/shared/main.js")
	x, _ := run([]*FileFacts{a, b, c, main}, map[string]string{
		"pkgs/core/tsconfig.json":  `{"compilerOptions":{"baseUrl":"src","paths":{"~/*":["*"]}}}`,
		"libs/shared/package.json": `{"name":"@org/shared","main":"./main.js"}`,
	})
	m := newJSModules(x)
	cases := []struct {
		from, spec string
		kind       specKind
		file       string
	}{
		{"pkgs/core/src/a.ts", "./b", specFile, "pkgs/core/src/b.ts"},
		{"pkgs/core/src/a.ts", "./b.js", specFile, "pkgs/core/src/b.ts"}, // .js names the .ts source
		{"pkgs/core/src/a.ts", "./c", specFile, "pkgs/core/src/c.tsx"},
		{"pkgs/core/src/a.ts", "~/b", specFile, "pkgs/core/src/b.ts"},
		{"pkgs/core/src/a.ts", "c", specFile, "pkgs/core/src/c.tsx"}, // baseUrl-relative bare
		{"pkgs/core/src/a.ts", "express", specExternal, ""},
		{"pkgs/core/src/a.ts", "@org/shared", specFile, "libs/shared/main.js"},
		{"pkgs/core/src/a.ts", "@org/shared/sub", specUnknown, ""},
		{"pkgs/core/src/a.ts", "./missing", specUnknown, ""},
		{"pkgs/core/src/a.ts", "../../../../x", specUnknown, ""},
		{"libs/shared/main.js", "~/b", specExternal, ""}, // no tsconfig above this importer
	}
	for _, tc := range cases {
		got := m.resolve(tc.from, tc.spec)
		if got.kind != tc.kind || (tc.file != "" && x.Files[got.file].Path != tc.file) {
			t.Errorf("%s %q: got kind=%d file=%d", tc.from, tc.spec, got.kind, got.file)
		}
	}
}

func TestJSExternalAndGlobals(t *testing.T) {
	app := jsFile("app.js")
	app.Imports = []Import{
		{Local: "express", Imported: "", Source: "express", Kind: "require"},
		{Local: "readFile", Imported: "readFile", Source: "fs", Kind: "require"},
	}
	app.Funcs = []Func{{ID: "app.js::f", Name: "f", Params: []string{"console"}}}
	app.Calls = []CallSite{
		{Func: -1, Callee: "express.Router", Recv: "express", Name: "Router", RecvCall: -1},
		{Func: -1, Callee: "readFile", Name: "readFile", RecvCall: -1},
		{Func: -1, Callee: "console.log", Recv: "console", Name: "log", RecvCall: -1},
		{Func: -1, Callee: "require", Name: "require", RecvCall: -1},
		{Func: 0, Callee: "console.log", Recv: "console", Name: "log", RecvCall: -1}, // shadowed by a parameter
		{Func: -1, Callee: "rows.find", Recv: "rows", Name: "find", RecvCall: -1},     // unknown receiver
	}
	x, r := run([]*FileFacts{app}, nil)
	want := []bool{true, true, true, true, false, false}
	for i, w := range want {
		if isExternal(x, r, "app.js", i) != w {
			t.Errorf("call %d external=%v want %v", i, !w, w)
		}
	}
}

func TestJSDynamicAndComputedStayUnresolved(t *testing.T) {
	lib := jsFile("lib.js")
	lib.Funcs = []Func{fn(lib.Path, "", "run")}
	lib.Exports = []Export{{Name: "run", Local: "run"}}
	app := jsFile("app.js")
	app.Imports = []Import{{Local: "lib", Imported: "", Source: "./lib", Kind: "require"}}
	app.Calls = []CallSite{
		{Func: -1, Callee: "lib[name]", Recv: "lib", Name: "[name]", RecvCall: -1},
		{Func: -1, Callee: "lib.run", Recv: "lib", Name: "run", RecvCall: -1},
	}
	app.Dynamic = true
	x, r := run([]*FileFacts{lib, app}, nil)
	if got := targetIDs(x, r, "app.js", 0); len(got) != 0 {
		t.Fatalf("computed member resolved: %v", got)
	}
	if got := targetIDs(x, r, "app.js", 1); len(got) != 1 {
		t.Fatalf("literal member should still resolve: %v", got)
	}
}

func TestJSSelfExportsAndDeterminism(t *testing.T) {
	m := jsFile("m.js")
	m.Funcs = []Func{fn(m.Path, "", "a"), fn(m.Path, "", "b")}
	m.Exports = []Export{{Name: "a", Local: "a"}}
	m.Calls = []CallSite{{Func: 1, Callee: "exports.a", Recv: "exports", Name: "a", RecvCall: -1}}
	x, r := run([]*FileFacts{m}, nil)
	if got := targetIDs(x, r, "m.js", 0); !reflect.DeepEqual(got, []string{"m.js::a"}) || isExternal(x, r, "m.js", 0) {
		t.Fatalf("exports.a(): %v", got)
	}
	for i := 0; i < 20; i++ {
		_, r2 := run([]*FileFacts{m}, nil)
		if !reflect.DeepEqual(r.Targets, r2.Targets) {
			t.Fatal("nondeterministic")
		}
	}
}

func TestJSRegisteredViaResolveAll(t *testing.T) {
	lib := jsFile("lib.js")
	lib.Funcs = []Func{fn(lib.Path, "", "run")}
	lib.Exports = []Export{{Name: "run", Local: "run"}}
	app := jsFile("app.js")
	app.Imports = []Import{{Local: "run", Imported: "run", Source: "./lib", Kind: "require"}}
	app.Calls = []CallSite{{Func: -1, Callee: "run", Name: "run", RecvCall: -1}}
	lib.Finalize()
	app.Finalize()
	x := NewIndex("/r", []*FileFacts{lib, app})
	r := ResolveAll(x)
	if len(r.Targets) != 1 {
		t.Fatalf("ResolveAll did not run the JS/TS resolver: %v", r.Targets)
	}
}

func closureApp(extra ...Binding) (*ProjectIndex, *Resolution) {
	dao := jsFile("lib/dao.js")
	dao.Funcs = []Func{fn(dao.Path, "", "RunDao"), fn(dao.Path, "RunDao", "run")}
	dao.Classes = []Class{{Name: "RunDao", CtorFunc: true, Methods: []int{1}}}
	dao.Exports = []Export{{Name: "=", Local: "RunDao"}}
	app := jsFile("app.js")
	app.Imports = []Import{{Local: "RunDao", Imported: "", Source: "./lib/dao", Kind: "require"}}
	outer := Func{ID: "app.js::H", Name: "H", Key: "1:0-9:1",
		Locals: append([]Binding{{Name: "dao", TypeExpr: "RunDao", FromCall: 0, FromParam: -1}}, extra...)}
	inner := Func{ID: "app.js::H.show", Name: "show", Class: "H", Key: "3:2-5:3"}
	app.Funcs = []Func{outer, inner}
	app.Calls = []CallSite{
		{Func: 0, Callee: "RunDao", Name: "RunDao", New: true, RecvCall: -1},
		{Func: 1, Callee: "dao.run", Recv: "dao", Name: "run", RecvCall: -1},
	}
	return run([]*FileFacts{dao, app}, nil)
}

func TestJSClosureReceiverFromEnclosingFunction(t *testing.T) {
	x, r := closureApp()
	if got := targetIDs(x, r, "app.js", 1); !reflect.DeepEqual(got, []string{"lib/dao.js::RunDao.run"}) {
		t.Fatalf("closure receiver: %v", got)
	}
}

func TestJSClosureReceiverReassignedStaysUnresolved(t *testing.T) {
	x, r := closureApp(Binding{Name: "dao", TypeExpr: "Other", FromCall: -1, FromParam: -1})
	if got := targetIDs(x, r, "app.js", 1); len(got) != 0 {
		t.Fatalf("reassigned closure receiver resolved: %v", got)
	}
}
