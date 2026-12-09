package xfile

import (
	"reflect"
	"testing"
)

// A class deriving a project base that derives a framework class inherits the
// framework's class base name and the framework itself.
func TestInheritedBasesAndFrameworksThroughProjectBase(t *testing.T) {
	base := pyFile_("app/base.py")
	base.HighFrameworks = []string{"django"}
	base.Classes = []Class{{Name: "BaseView", Key: "1:0-2:0", Bases: []string{"View"}}}
	views := pyFile_("app/views.py")
	views.Imports = []Import{{Local: "BaseView", Imported: "BaseView", Source: "app.base"}}
	views.Classes = []Class{{Name: "PingView", Key: "5:0-9:0", Bases: []string{"BaseView"}}}
	views.Funcs = []Func{{Name: "get", Class: "PingView", Params: []string{"self", "request", "host"}}}
	views.Classes[0].Methods = []int{0}
	plain := pyFile_("app/plain.py")
	plain.Classes = []Class{{Name: "Plain", Key: "3:0-4:0"}}

	x, r := pyResolve(base, views, plain)
	vs := Solve(x, r)

	v := vs["app/views.py"]
	if got := v.InheritedBases("5:0-9:0"); !reflect.DeepEqual(got, []string{"View"}) {
		t.Fatalf("InheritedBases = %v, want [View]", got)
	}
	if got := v.InheritedFrameworks(); !reflect.DeepEqual(got, []string{"django"}) {
		t.Fatalf("InheritedFrameworks = %v, want [django]", got)
	}
	// The base itself and an unrelated file inherit nothing.
	for _, p := range []string{"app/base.py", "app/plain.py"} {
		if b := vs[p].InheritedFrameworks(); len(b) != 0 {
			t.Fatalf("%s frameworks = %v, want none", p, b)
		}
	}
	if b := vs["app/base.py"].InheritedBases("1:0-2:0"); len(b) != 0 {
		t.Fatalf("base bases = %v, want none", b)
	}
}

// A framework whose profile has no class_bases entry matching the inherited
// names is not passed on.
func TestInheritedFrameworksFilteredByClassBases(t *testing.T) {
	base := pyFile_("app/base.py")
	base.HighFrameworks = []string{"flask", "laravel"}
	base.Classes = []Class{{Name: "B", Key: "1:0-2:0", Bases: []string{"Controller"}}}
	child := pyFile_("app/child.py")
	child.Imports = []Import{{Local: "B", Imported: "B", Source: "app.base"}}
	child.Classes = []Class{{Name: "C", Key: "4:0-5:0", Bases: []string{"B"}}}
	x, r := pyResolve(base, child)
	got := Solve(x, r)["app/child.py"].InheritedFrameworks()
	if !reflect.DeepEqual(got, []string{"laravel"}) {
		t.Fatalf("InheritedFrameworks = %v, want [laravel]", got)
	}
}
