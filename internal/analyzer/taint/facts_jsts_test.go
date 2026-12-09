//go:build cgo

package taint_test

import (
	"reflect"
	"testing"
)

func TestFactsJS_RequireClassExports(t *testing.T) {
	f := jsFacts(t, `const { find } = require('./repo');
class Svc extends Base {
  constructor(repo) { super(); this.repo = repo; this.dao = new Dao(1); }
  static run(a, ...rest) {
    let q = `+"`x${a}`"+`;
    if (a) { q = q + req.query.n; }
    const r = this.repo.find(escape(q), a);
    return db.query(q, [a]);
  }
}
const mk = () => new Svc(1);
module.exports = { run: mk, Svc };
`)
	if len(f.Imports) != 1 || f.Imports[0].Kind != "require" || f.Imports[0].Source != "./repo" || f.Imports[0].Local != "find" {
		t.Fatalf("imports = %+v", f.Imports)
	}
	if len(f.Exports) != 2 {
		t.Fatalf("exports = %+v", f.Exports)
	}
	_, run := funcNamed(t, f, "run")
	if !run.Static || !run.Variadic || run.Class != "Svc" {
		t.Errorf("run = %+v", run)
	}
	// Ret: db.query(...) result via a call; its first argument q = template(a) + source.
	_, q := callNamed(t, f, "db.query")
	if !q.Args[0].Source || !reflect.DeepEqual(q.Args[0].Params, ints(0)) {
		t.Errorf("db.query args = %+v", q.Args)
	}
	_, ctor := funcNamed(t, f, "constructor")
	var fromParam, fromNew bool
	for _, b := range ctor.ThisFields {
		if b.Name == "repo" && b.FromParam == 0 {
			fromParam = true
		}
		if b.Name == "dao" && b.TypeExpr == "Dao" {
			fromNew = true
		}
	}
	if !fromParam || !fromNew {
		t.Errorf("this fields = %+v", ctor.ThisFields)
	}
	_, nc := callNamed(t, f, "Dao")
	if !nc.New {
		t.Error("new Dao() must set New")
	}
	_, mk := funcNamed(t, f, "mk")
	if mk.RetType != "Svc" {
		t.Errorf("arrow expression body RetType = %q", mk.RetType)
	}
	// module.exports values are exports, not value references.
	for _, v := range f.ValueRefs {
		if v == "mk" || v == "Svc" {
			t.Errorf("%q must not be a value reference", v)
		}
	}
}

func TestFactsJS_ConstructorFunctionClass(t *testing.T) {
	f := jsFacts(t, "function Ctor() { this.byId = (id) => { return id; }; }\nCtor.prototype.find = function (q) { return q; };\n")
	var cls int = -1
	for i, c := range f.Classes {
		if c.Name == "Ctor" && c.CtorFunc {
			cls = i
		}
	}
	if cls < 0 {
		t.Fatalf("classes = %+v", f.Classes)
	}
	if len(f.Classes[cls].Methods) != 2 {
		t.Errorf("ctor methods = %v", f.Classes[cls].Methods)
	}
	_, by := funcNamed(t, f, "byId")
	if by.Class != "Ctor" || !reflect.DeepEqual(by.Ret.Params, ints(0)) {
		t.Errorf("byId = %+v", by)
	}
}

func TestFactsJS_Dynamic(t *testing.T) {
	cases := map[string]bool{
		"const m = require(name);\n":  true,
		"const m = require('x');\n":   false,
		"module.exports[name] = 1;\n": true,
		"const m = import(name);\n":   true,
		"const x = 1;\n":              false,
	}
	for src, want := range cases {
		if got := jsFacts(t, src).Dynamic; got != want {
			t.Errorf("%q Dynamic = %v want %v", src, got, want)
		}
	}
}

func TestFactsJS_SpreadAndCallbackRefs(t *testing.T) {
	f := jsFacts(t, "function f(a) { app.use(handler, ...rest); return a; }\n")
	_, c := callNamed(t, f, "app.use")
	if !c.Spread {
		t.Errorf("use = %+v", c)
	}
	found := false
	for _, v := range f.ValueRefs {
		if v == "handler" {
			found = true
		}
	}
	if !found {
		t.Errorf("ValueRefs = %v", f.ValueRefs)
	}
}

func TestFactsTS_ParameterPropertiesAndDefaults(t *testing.T) {
	f := tsFacts(t, `import def, * as ns from './x';
export class Svc extends Base implements I {
  private cache = new Map();
  repo: Repo;
  constructor(private readonly dao: Repo, x: string) { super(); }
  find(q: string): any {
    const v: string = q;
    return this.dao.find(v);
  }
}
export default function h(a: number) { return a; }
`)
	if len(f.Imports) != 2 || f.Imports[0].Kind != "es" {
		t.Fatalf("imports = %+v", f.Imports)
	}
	if len(f.Classes) != 1 {
		t.Fatalf("classes = %+v", f.Classes)
	}
	c := f.Classes[0]
	if !reflect.DeepEqual(c.Implements, []string{"I"}) || !reflect.DeepEqual(c.Bases, []string{"Base"}) {
		t.Errorf("class = %+v", c)
	}
	fields := map[string]string{}
	for _, b := range c.Fields {
		fields[b.Name] = b.TypeExpr
	}
	if fields["dao"] != "Repo" || fields["repo"] != "Repo" || fields["cache"] != "Map" {
		t.Errorf("fields = %v", fields)
	}
	_, find := callNamed(t, f, "this.dao.find")
	if !reflect.DeepEqual(find.Args[0].Params, ints(0)) {
		t.Errorf("find args = %+v", find.Args)
	}
	var def bool
	for _, e := range f.Exports {
		if e.Name == "default" && e.Local == "h" {
			def = true
		}
	}
	if !def {
		t.Errorf("exports = %+v", f.Exports)
	}
}
