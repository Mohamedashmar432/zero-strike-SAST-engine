//go:build cgo

package taint_test

import (
	"reflect"
	"testing"
)

func TestFactsJava_ClassFieldsCallsSanitizers(t *testing.T) {
	f := javaFacts(t, `package a.b;
import a.c.Dao;
import a.d.*;
public class A extends Base implements I {
  private Dao dao = new Dao();
  @Autowired private Svc svc;
  public A(Dao d) { this.dao = d; }
  public static String run(String a, int... n) {
    String q = "x" + a;
    String v = req.getParameter("n");
    int k = Integer.parseInt(v);
    dao.find(StringEscapeUtils.escapeHtml4(q), new File(a), v, k);
    return new B().go(q);
  }
}
`)
	if f.Package != "a.b" {
		t.Errorf("package = %q", f.Package)
	}
	kinds := map[string]string{}
	for _, im := range f.Imports {
		kinds[im.Local] = im.Kind + ":" + im.Source
	}
	if kinds["Dao"] != "single:a.c.Dao" || kinds["*"] != "ondemand:a.d" {
		t.Errorf("imports = %v", kinds)
	}
	if len(f.Classes) != 1 || !reflect.DeepEqual(f.Classes[0].Bases, []string{"Base"}) || !reflect.DeepEqual(f.Classes[0].Implements, []string{"I"}) {
		t.Fatalf("classes = %+v", f.Classes)
	}
	fields := map[string]string{}
	for _, b := range f.Classes[0].Fields {
		fields[b.Name] = b.TypeExpr
	}
	if fields["dao"] != "Dao" || fields["svc"] != "Svc" {
		t.Errorf("fields = %v", fields)
	}
	_, run := funcNamed(t, f, "run")
	if !run.Static || !run.Variadic || run.ID != "m::A.run/1" {
		t.Errorf("run = %+v", run)
	}
	_, find := callNamed(t, f, "dao.find")
	if find.Args[0].San == nil || !reflect.DeepEqual(find.Args[0].San.Params, ints(0)) {
		t.Errorf("escapeHtml4 arg = %+v", find.Args[0])
	}
	if !find.Args[2].Source {
		t.Errorf("v must carry the request source: %+v", find.Args[2])
	}
	// Integer.parseInt is a cast: no call site, and its result is covered for every kind.
	if find.Args[3].San == nil || find.Args[3].San.Kinds != 0xFFFF {
		t.Errorf("cast arg = %+v", find.Args[3])
	}
	nf, nfc := callNamed(t, f, "File")
	_ = nf
	if !nfc.New || !reflect.DeepEqual(nfc.Args[0].Params, ints(0)) {
		t.Errorf("new File = %+v", nfc)
	}
	_, g := callNamed(t, f, "new B().go")
	if g.RecvCall < 0 || f.Calls[g.RecvCall].Callee != "B" {
		t.Errorf("go = %+v", g)
	}
	_, ctor := funcNamed(t, f, "A")
	if len(ctor.ThisFields) != 1 || ctor.ThisFields[0].FromParam != 0 {
		t.Errorf("ctor = %+v", ctor)
	}
}
