//go:build cgo

package taint_test

import (
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	pythonparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

type fview struct {
	calls map[string]xfile.Summary
	seeds map[string][]xfile.Fact
	ck    map[string]xfile.Summary
	fk    map[string][]xfile.Fact
}

func newFView(f *ir.IRFile, calls map[string]xfile.Summary, seeds map[string][]xfile.Fact) *fview {
	v := &fview{ck: map[string]xfile.Summary{}, fk: map[string][]xfile.Fact{}}
	ir.Walk(f.Root, func(n *ir.IRNode) bool {
		switch n.Kind {
		case ir.NodeKindCall:
			if src, _ := n.Attrs["callee_src"].(string); src != "" {
				if s, ok := calls[src]; ok {
					v.ck[xfile.NodeKey(n.Location)] = s
				}
			}
		case ir.NodeKindFunction:
			if name, _ := n.Attrs["function_name"].(string); name != "" {
				if s, ok := seeds[name]; ok {
					v.fk[xfile.NodeKey(n.Location)] = s
				}
			}
		}
		return true
	})
	return v
}
func (v *fview) ParamSeeds(k string) ([]xfile.Fact, bool)  { s, ok := v.fk[k]; return s, ok }
func (v *fview) Callee(k string) (xfile.Summary, int, bool) { s, ok := v.ck[k]; return s, 0, ok }
func (v *fview) InheritedBases(string) []string             { return nil }
func (v *fview) InheritedFrameworks() []string              { return nil }
func (v *fview) DepsDigest() string                         { return "" }

func xTaint(t *testing.T, src string, calls map[string]xfile.Summary, seeds map[string][]xfile.Fact, legacy bool) taint.Result {
	t.Helper()
	f, _, err := pythonparser.NewIRBuilder().Build("a.py", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	o := taint.Options{Legacy: legacy}
	if calls != nil || seeds != nil {
		o.XFile = newFView(f, calls, seeds)
	}
	return taint.BuildContextWithOptions(f, symboltable.NewBuilder().Build(f), nil, o)
}

func TestXFileSeedingJoin(t *testing.T) {
	two := "def a(p):\n    return p\ndef b(p):\n    return p\n"
	strong := xfile.Fact{Level: xfile.Strong, XFile: true}
	weak := xfile.Fact{Level: xfile.Weak}
	clean := xfile.Fact{Level: xfile.Clean}
	cases := []struct {
		name         string
		a, b         xfile.Fact
		tainted, wk  bool
		xfile        bool
		residualKind bool
	}{
		{"strong+clean", strong, clean, true, false, true, false},
		{"weak+clean", weak, clean, true, true, false, false},
		{"clean+clean", clean, clean, false, false, false, false},
		{"strong+weak", weak, strong, true, false, true, false},
		{"residual", xfile.Fact{Level: xfile.Clean, Res: xfile.Strong, Except: uint16(taint.Set(taint.KindHTML))}, clean, false, false, false, true},
	}
	for _, c := range cases {
		res := xTaint(t, two, nil, map[string][]xfile.Fact{"a": {c.a}, "b": {c.b}}, false)
		if res.Tainted["p"] != c.tainted || res.Weak["p"] != c.wk || res.XFile["p"] != c.xfile {
			t.Errorf("%s: tainted=%v weak=%v xfile=%v", c.name, res.Tainted["p"], res.Weak["p"], res.XFile["p"])
		}
		if _, ok := res.Residual["p"]; ok != c.residualKind {
			t.Errorf("%s: residual present=%v", c.name, ok)
		}
	}
	// A function the view skipped keeps today's weak seeding for its names.
	res := xTaint(t, "def a(p):\n    return p\ndef b(q):\n    return q\n", nil, map[string][]xfile.Fact{"a": {{Level: xfile.Clean}}}, false)
	if res.Tainted["p"] || !res.Tainted["q"] || !res.Weak["q"] {
		t.Errorf("skipped function must keep weak seeding: p=%v q=%v/%v", res.Tainted["p"], res.Tainted["q"], res.Weak["q"])
	}
	// Open default: the view hands back Weak and the parameter stays weak as today.
	res = xTaint(t, "def a(p):\n    return p\n", nil, map[string][]xfile.Fact{"a": {{Level: xfile.Weak}}}, false)
	if !res.Tainted["p"] || !res.Weak["p"] {
		t.Error("open function must stay weakly tainted")
	}
}

func TestXFileSanitizerHelperInAssignment(t *testing.T) {
	src := "def f():\n    a = request.args['x']\n    x = clean(a)\n    y = konst(a)\n    z = svc.get()\n"
	calls := map[string]xfile.Summary{
		"clean":   {San: &xfile.SanSummary{Kinds: uint16(taint.Set(taint.KindShell)), Params: []int{0}}},
		"konst":   {Const: true},
		"svc.get": {Src: true, XFile: true},
	}
	res := xTaint(t, src, calls, map[string][]xfile.Fact{}, false)
	if !res.Tainted["a"] || res.Weak["a"] {
		t.Fatal("a must be strongly tainted")
	}
	if res.Tainted["x"] {
		t.Error("x = clean(a): sanitizer helper must clear taint")
	}
	if r, ok := res.Residual["x"]; !ok || !r.Except.Has(taint.KindShell) || r.Except.Has(taint.KindHTML) {
		t.Errorf("x residual = %+v ok=%v, want shell-only", r, ok)
	}
	if res.Tainted["y"] {
		t.Error("y = konst(a): constant helper must clear taint")
	}
	if !res.Tainted["z"] || res.Weak["z"] || !res.XFile["z"] {
		t.Errorf("z = svc.get(): tainted=%v weak=%v xfile=%v, want strong cross-file", res.Tainted["z"], res.Weak["z"], res.XFile["z"])
	}
	// Without the view the helpers do not clear.
	base := xTaint(t, src, nil, nil, false)
	if !base.Tainted["x"] || !base.Tainted["y"] {
		t.Error("baseline: x and y stay tainted without a view")
	}
}

func TestXFileResolvedAttributeCallWeakAndClean(t *testing.T) {
	src := "def f():\n    x = svc.get()\n    y = svc.other()\n"
	calls := map[string]xfile.Summary{"svc.get": {Weak: true, XFile: true}, "svc.other": {Const: true}}
	res := xTaint(t, src, calls, map[string][]xfile.Fact{}, false)
	if !res.Tainted["x"] || !res.Weak["x"] || res.XFile["x"] {
		t.Errorf("x: tainted=%v weak=%v xfile=%v, want weak, not xfile-marked", res.Tainted["x"], res.Weak["x"], res.XFile["x"])
	}
	if res.Tainted["y"] {
		t.Error("y: constant summary")
	}
}

func TestXFileNilViewByteIdentical(t *testing.T) {
	srcs := []string{
		"def f(a, b):\n    x = a\n    y = clean(b)\n    return x\n",
		"def f():\n    a = request.args['x']\n    b = html.escape(a)\n    c = svc.get(a)\n",
	}
	for _, src := range srcs {
		f, _, _ := pythonparser.NewIRBuilder().Build("a.py", []byte(src))
		sym := symboltable.NewBuilder().Build(f)
		a := taint.BuildContextWithOptions(f, sym, nil, taint.Options{})
		var nilView xfile.FileView
		b := taint.BuildContextWithOptions(f, sym, nil, taint.Options{XFile: nilView})
		if !reflect.DeepEqual(a, b) || len(b.XFile) != 0 {
			t.Errorf("nil view changed the result for %q", src)
		}
		// Legacy ignores a view entirely.
		la := xTaint(t, src, nil, nil, true)
		lb := xTaint(t, src, map[string]xfile.Summary{"clean": {Const: true}}, map[string][]xfile.Fact{"f": {{}, {}}}, true)
		if !reflect.DeepEqual(la, lb) {
			t.Errorf("legacy must ignore the view for %q", src)
		}
	}
}
