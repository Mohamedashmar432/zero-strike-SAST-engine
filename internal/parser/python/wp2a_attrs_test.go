//go:build cgo

package python_test

import (
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	pythonparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
)

func buildPy(t *testing.T, src string) *ir.IRFile {
	t.Helper()
	f, _, err := pythonparser.NewIRBuilder().Build("m.py", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestWP2a_ImportBindings(t *testing.T) {
	cases := []struct {
		src  string
		kind string
		want []string
	}{
		{"import a.b\n", "import", []string{"a||a.b"}},
		{"import a.b as c\n", "import", []string{"c||a.b"}},
		{"import os, sys\n", "import", []string{"os||os", "sys||sys"}},
		{"from .x import f as g\n", "from", []string{"g|f|.x"}},
		{"from m import a, b\n", "from", []string{"a|a|m", "b|b|m"}},
		{"from m import *\n", "star", []string{"*|*|m"}},
	}
	for _, c := range cases {
		imps := ir.FindByKind(buildPy(t, c.src).Root, ir.NodeKindImport)
		if len(imps) != 1 {
			t.Fatalf("%q: %d imports", c.src, len(imps))
		}
		if got := imps[0].Attrs["import_kind"]; got != c.kind {
			t.Errorf("%q kind = %v, want %s", c.src, got, c.kind)
		}
		if got, _ := imps[0].Attrs["import_bindings"].([]string); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q bindings = %v, want %v", c.src, got, c.want)
		}
	}
}

func TestWP2a_AllNames(t *testing.T) {
	f := buildPy(t, "__all__ = ['a', \"b\"]\n")
	if got, _ := f.Root.Attrs["all_names"].([]string); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("all_names = %v", got)
	}
	f = buildPy(t, "__all__ = ['a'] + other\n")
	if _, ok := f.Root.Attrs["all_names"]; ok {
		t.Error("non-literal __all__ must not set all_names")
	}
	f = buildPy(t, "x = ['a']\n")
	if _, ok := f.Root.Attrs["all_names"]; ok {
		t.Error("all_names set without __all__")
	}
}

func TestWP2a_ParamDefaultsAndLhsType(t *testing.T) {
	f := buildPy(t, "def f(a, b=1, c: int = 2, d: str = None, *args, **kw):\n    pass\n")
	fn := ir.FindByKind(f.Root, ir.NodeKindFunction)[0]
	params, _ := fn.Attrs["parameters"].([]string)
	defs, _ := fn.Attrs["param_defaults"].([]string)
	if len(params) != len(defs) {
		t.Fatalf("misaligned %v / %v", params, defs)
	}
	if want := []string{"", "1", "2", "None", "", ""}; !reflect.DeepEqual(defs, want) {
		t.Errorf("param_defaults = %v, want %v", defs, want)
	}
	f = buildPy(t, "x: int = 5\ny = 6\n")
	as := ir.FindByKind(f.Root, ir.NodeKindAssignment)
	if as[0].Attrs["lhs_type"] != "int" {
		t.Errorf("lhs_type = %v", as[0].Attrs["lhs_type"])
	}
	if _, ok := as[1].Attrs["lhs_type"]; ok {
		t.Error("plain assignment has lhs_type")
	}
}
