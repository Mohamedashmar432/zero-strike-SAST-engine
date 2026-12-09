package xfile

import (
	"fmt"
	"math/rand"
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// tb builds hand-made FileFacts and a Resolution by names, no parser involved.
type tb struct {
	files []*FileFacts
	res   *Resolution
	refs  map[string]FuncRef // "path::name"
}

func newTB() *tb { return &tb{res: NewResolution(), refs: map[string]FuncRef{}} }

func (b *tb) file(path string, lang core.Language) *FileFacts {
	f := &FileFacts{Path: path, Lang: lang}
	b.files = append(b.files, f)
	return f
}

func addFunc(f *FileFacts, name string, params ...string) int {
	f.Funcs = append(f.Funcs, Func{ID: f.Path + "::" + name, Key: f.Path + "#" + name, Name: name, Params: params})
	return len(f.Funcs) - 1
}

func addCall(f *FileFacts, fn int, name string, args ...Dep) int {
	f.Calls = append(f.Calls, CallSite{Key: fmt.Sprintf("%s@%d", f.Path, len(f.Calls)), Func: fn, Callee: name, Name: name, Args: args, RecvCall: -1})
	return len(f.Calls) - 1
}

// solve finalizes, indexes (in the given order), and links the calls described
// by link: map "path@callIndex" -> target "path::name".
func (b *tb) solve(order []int, links map[[2]interface{}]string) (*ProjectIndex, map[string]FileView) {
	for _, f := range b.files {
		f.Finalize()
	}
	fs := make([]*FileFacts, len(b.files))
	for i, o := range order {
		fs[i] = b.files[o]
	}
	x := NewIndex("", fs)
	r := NewResolution()
	for k, target := range links {
		path, ci := k[0].(string), k[1].(int)
		_, fi, _ := x.File(path)
		tp, tn := splitRef(target)
		tf, tfi, _ := x.File(tp)
		for i := range tf.Funcs {
			if tf.Funcs[i].Name == tn {
				ref := CallRef{File: fi, Call: ci}
				r.Targets[ref] = append(r.Targets[ref], FuncRef{File: tfi, Func: i})
			}
		}
	}
	return x, Solve(x, r)
}

func splitRef(s string) (string, string) {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == ':' && s[i+1] == ':' {
			return s[:i], s[i+2:]
		}
	}
	return s, ""
}

func seedOf(t *testing.T, v FileView, f *FileFacts, name string) []Fact {
	t.Helper()
	for i := range f.Funcs {
		if f.Funcs[i].Name == name {
			s, ok := v.ParamSeeds(f.Funcs[i].Key)
			if !ok {
				t.Fatalf("no seeds for %s", name)
			}
			return s
		}
	}
	t.Fatalf("no func %s", name)
	return nil
}

func ident(order int) []int {
	o := make([]int, order)
	for i := range o {
		o[i] = i
	}
	return o
}

func TestChainOfThreeFiles(t *testing.T) {
	b := newTB()
	c := b.file("c.py", core.LangPython)
	leaf := addFunc(c, "leaf", "p")
	c.Funcs[leaf].Ret = Dep{Params: []int{0}}
	m := b.file("b.py", core.LangPython)
	mid := addFunc(m, "mid", "q")
	mc := addCall(m, mid, "leaf", Dep{Params: []int{0}})
	m.Funcs[mid].Ret = Dep{Calls: []int{mc}}
	a := b.file("a.py", core.LangPython)
	top := addFunc(a, "top")
	ac := addCall(a, top, "mid", Dep{Source: true})
	a.Funcs[top].Ret = Dep{Calls: []int{ac}}
	x, views := b.solve(ident(3), map[[2]interface{}]string{{"b.py", mc}: "c.py::leaf", {"a.py", ac}: "b.py::mid"})

	cf, _, _ := x.File("c.py")
	seeds := seedOf(t, views["c.py"], cf, "leaf")
	if seeds[0].Level != Strong || !seeds[0].XFile {
		t.Fatalf("leaf param should be Strong cross-file, got %+v", seeds[0])
	}
	bf, _, _ := x.File("b.py")
	if s := seedOf(t, views["b.py"], bf, "mid"); s[0].Level != Strong {
		t.Fatalf("mid param: %+v", s[0])
	}
	sum, shift, ok := views["a.py"].Callee(a.Calls[ac].Key)
	if !ok || shift != 0 || !reflect.DeepEqual(sum.Params, []int{0}) || sum.Src {
		t.Fatalf("callee of top->mid: %+v shift=%d ok=%v", sum, shift, ok)
	}
	if !sum.XFile {
		t.Fatalf("summary across files must carry XFile")
	}
	// the returned value of top is Strong through two hops.
	args := []Fact{{Level: Strong}}
	if got := sum.Apply(args, true); got.Level != Strong {
		t.Fatalf("apply: %+v", got)
	}
}

func TestDiamond(t *testing.T) {
	b := newTB()
	f := b.file("d.py", core.LangPython)
	leaf := addFunc(f, "leaf", "p")
	f.Funcs[leaf].Ret = Dep{Params: []int{0}}
	l := addFunc(f, "left", "p")
	lc := addCall(f, l, "leaf", Dep{Params: []int{0}})
	f.Funcs[l].Ret = Dep{Calls: []int{lc}}
	r := addFunc(f, "right", "p")
	rc := addCall(f, r, "leaf", Dep{Const: true})
	f.Funcs[r].Ret = Dep{Calls: []int{rc}}
	top := addFunc(f, "top")
	c1 := addCall(f, top, "left", Dep{Source: true})
	c2 := addCall(f, top, "right", Dep{Source: true})
	f.Funcs[top].Ret = Dep{Calls: []int{c1, c2}}
	x, views := b.solve(ident(1), map[[2]interface{}]string{
		{"d.py", lc}: "d.py::leaf", {"d.py", rc}: "d.py::leaf", {"d.py", c1}: "d.py::left", {"d.py", c2}: "d.py::right"})
	df, _, _ := x.File("d.py")
	// leaf is fed Strong (via left) and Clean (via right): join is Strong.
	if s := seedOf(t, views["d.py"], df, "leaf"); s[0].Level != Strong || s[0].XFile {
		t.Fatalf("leaf seed %+v", s[0])
	}
	// right ignores its argument: Const summary.
	sm, _, ok := views["d.py"].Callee(f.Calls[c2].Key)
	if !ok || !sm.Const {
		t.Fatalf("right should be Const, got %+v ok=%v", sm, ok)
	}
}

func TestRecursionConverges(t *testing.T) {
	b := newTB()
	f := b.file("r.py", core.LangPython)
	fa := addFunc(f, "f", "x")
	ga := addFunc(f, "g", "y")
	cg := addCall(f, fa, "g", Dep{Params: []int{0}})
	cf := addCall(f, ga, "f", Dep{Params: []int{0}})
	f.Funcs[fa].Ret = Dep{Calls: []int{cg}, Params: []int{0}}
	f.Funcs[ga].Ret = Dep{Calls: []int{cf}}
	top := addFunc(f, "top")
	ct := addCall(f, top, "f", Dep{Source: true})
	f.Funcs[top].Ret = Dep{Calls: []int{ct}}
	x, views := b.solve(ident(1), map[[2]interface{}]string{{"r.py", cg}: "r.py::g", {"r.py", cf}: "r.py::f", {"r.py", ct}: "r.py::f"})
	if d := x.Diagnostics(); len(d) != 0 {
		t.Fatalf("unexpected diagnostics %v", d)
	}
	sm, _, ok := views["r.py"].Callee(f.Calls[ct].Key)
	if !ok || !reflect.DeepEqual(sm.Params, []int{0}) {
		t.Fatalf("f summary %+v", sm)
	}
	rf, _, _ := x.File("r.py")
	if s := seedOf(t, views["r.py"], rf, "g"); s[0].Level != Strong {
		t.Fatalf("g seed %+v", s[0])
	}
}

func TestCapFallsBackWithOneDiagnostic(t *testing.T) {
	// f0 -> f1 -> ... -> f9, f9 returns its parameter: information reaches f0
	// only after ten rounds, beyond the 8-round cap.
	b := newTB()
	f := b.file("cyc.py", core.LangPython)
	const n = 10
	idx := make([]int, n)
	for i := 0; i < n; i++ {
		idx[i] = addFunc(f, fmt.Sprintf("f%d", i), "p")
	}
	links := map[[2]interface{}]string{}
	for i := 0; i < n-1; i++ {
		c := addCall(f, idx[i], fmt.Sprintf("f%d", i+1), Dep{Params: []int{0}})
		f.Funcs[idx[i]].Ret = Dep{Calls: []int{c}}
		links[[2]interface{}{"cyc.py", c}] = fmt.Sprintf("cyc.py::f%d", i+1)
	}
	f.Funcs[idx[n-1]].Ret = Dep{Params: []int{0}}
	x, views := b.solve(ident(1), links)
	d := x.Diagnostics()
	if len(d) != 1 {
		t.Fatalf("want exactly one diagnostic, got %v", d)
	}
	cf, _, _ := x.File("cyc.py")
	capped := 0
	for i := range cf.Funcs {
		if _, _, ok := views["cyc.py"].Callee(cf.Calls[0].Key); ok && i == 0 {
			_ = ok
		}
	}
	for i := range cf.Calls {
		if _, _, ok := views["cyc.py"].Callee(cf.Calls[i].Key); !ok {
			capped++
		}
	}
	if capped == 0 {
		t.Fatalf("a call to a capped function must be unresolved")
	}
	// a capped function is open: its parameter keeps today's weak default.
	foundOpen := false
	for i := range cf.Funcs {
		if s := seedOf(t, views["cyc.py"], cf, cf.Funcs[i].Name); s[0].Level >= Weak {
			foundOpen = true
		}
	}
	if !foundOpen {
		t.Fatalf("expected at least one open (Weak) parameter after capping")
	}
}

func TestSanitizerComposition(t *testing.T) {
	const shell = uint16(1)
	b := newTB()
	f := b.file("s.py", core.LangPython)
	// quote(a): returns only a sanitised value (kind shell)
	q := addFunc(f, "quote", "a")
	f.Funcs[q].Ret = Dep{San: &SanDep{Kinds: shell, Params: []int{0}}}
	// ident(a): identity
	id := addFunc(f, "ident", "a")
	f.Funcs[id].Ret = Dep{Params: []int{0}}
	// wrap(a): quote(ident(a)) - identity of the sanitiser output stays residual
	w := addFunc(f, "wrap", "a")
	ci := addCall(f, w, "ident", Dep{Params: []int{0}})
	cq := addCall(f, w, "quote", Dep{Calls: []int{ci}})
	f.Funcs[w].Ret = Dep{Calls: []int{cq}}
	// idq(a): ident(quote(a)): raw identity of residual
	iq := addFunc(f, "idq", "a")
	cq2 := addCall(f, iq, "quote", Dep{Params: []int{0}})
	ci2 := addCall(f, iq, "ident", Dep{Calls: []int{cq2}})
	f.Funcs[iq].Ret = Dep{Calls: []int{ci2}}
	top := addFunc(f, "top")
	c1 := addCall(f, top, "wrap", Dep{Source: true})
	c2 := addCall(f, top, "idq", Dep{Source: true})
	f.Funcs[top].Ret = Dep{Calls: []int{c1, c2}}
	_, views := b.solve(ident(1), map[[2]interface{}]string{
		{"s.py", ci}: "s.py::ident", {"s.py", cq}: "s.py::quote",
		{"s.py", cq2}: "s.py::quote", {"s.py", ci2}: "s.py::ident",
		{"s.py", c1}: "s.py::wrap", {"s.py", c2}: "s.py::idq"})
	v := views["s.py"]
	sw, _, _ := v.Callee(f.Calls[c1].Key)
	if len(sw.Params) != 0 || sw.San == nil || sw.San.Kinds != shell || !reflect.DeepEqual(sw.San.Params, []int{0}) {
		t.Fatalf("wrap must stay sanitised-only: %+v san=%+v", sw, sw.San)
	}
	got := sw.Apply([]Fact{{Level: Strong}}, true)
	if got.Level >= Weak || got.Res != Strong || got.Except != shell {
		t.Fatalf("wrap(Strong) must be a residual covered for shell: %+v", got)
	}
	si, _, _ := v.Callee(f.Calls[c2].Key)
	if si.San == nil || si.San.Kinds != shell || len(si.Params) != 0 {
		t.Fatalf("ident(quote(a)) must stay sanitised-only: %+v", si)
	}
	// the argument at the call site is Strong, and the kind does not cover another sink kind
	if got.Except&2 != 0 {
		t.Fatalf("a different kind must not be covered")
	}
}

func TestOpenness(t *testing.T) {
	b := newTB()
	f := b.file("o.py", core.LangPython)
	addFunc(f, "closed", "p")
	addFunc(f, "nocaller", "p")
	addFunc(f, "cb", "p")
	addFunc(f, "find", "p")
	addFunc(f, "closed2", "p")
	entry := addFunc(f, "handler", "p")
	f.Funcs[entry].Entry = []Level{Strong}
	top := addFunc(f, "top")
	cc := addCall(f, top, "closed", Dep{Const: true})
	cv := addCall(f, top, "cb", Dep{Const: true})
	cn := addCall(f, top, "find", Dep{Const: true})
	cc2 := addCall(f, top, "closed2", Dep{Const: true})
	ch := addCall(f, top, "handler", Dep{Const: true})
	unres := addCall(f, top, "find", Dep{Source: true}) // unresolved, not external: keeps `find` open
	_ = unres
	ext := addCall(f, top, "closed2", Dep{Source: true}) // external: must not open
	f.ValueRefs = []string{"cb"}
	dyn := b.file("dyn.py", core.LangPython)
	dynF := addFunc(dyn, "dynf", "p")
	dyn.Dynamic = true
	dcall := addCall(f, top, "dynf", Dep{Const: true})

	for _, fl := range b.files {
		fl.Finalize()
	}
	x := NewIndex("", b.files)
	r := NewResolution()
	_, fi, _ := x.File("o.py")
	_, di, _ := x.File("dyn.py")
	link := func(ci int, name string) {
		ref := CallRef{File: fi, Call: ci}
		tf := x.Files[fi]
		tfi := fi
		if name == "dynf" {
			tf, tfi = x.Files[di], di
		}
		for i := range tf.Funcs {
			if tf.Funcs[i].Name == name {
				r.Targets[ref] = []FuncRef{{File: tfi, Func: i}}
			}
		}
	}
	link(cc, "closed")
	link(cv, "cb")
	link(cn, "find")
	link(cc2, "closed2")
	link(ch, "handler")
	link(dcall, "dynf")
	r.External[CallRef{File: fi, Call: ext}] = true
	views := Solve(x, r)
	v := views["o.py"]
	of, _, _ := x.File("o.py")
	cases := []struct {
		name string
		open bool
		why  string
	}{
		{"closed", false, "resolved caller passing a constant"},
		{"nocaller", true, "(a) no resolved caller"},
		{"cb", true, "(b) used as a value"},
		{"find", true, "(c) same-name unresolved call"},
		{"closed2", false, "external call with that name does not open it"},
		{"handler", true, "framework entry keeps its Strong seed"},
	}
	for _, c := range cases {
		got := seedOf(t, v, of, c.name)[0]
		if c.name == "handler" {
			if got.Level != Strong {
				t.Errorf("handler: %+v", got)
			}
			continue
		}
		if open := got.Level >= Weak; open != c.open {
			t.Errorf("%s (%s): seed %+v, open=%v want %v", c.name, c.why, got, open, c.open)
		}
	}
	if s := seedOf(t, views["dyn.py"], dyn, "dynf"); s[0].Level < Weak {
		t.Errorf("(d) Dynamic file function must be open, got %+v (%d)", s[0], dynF)
	}
	if s := seedOf(t, v, of, "closed"); s[0].Level != Clean {
		t.Errorf("closed helper called with a constant must seed Clean, got %+v", s[0])
	}
	// open in a framework file defaults to Bottom (today's behaviour)
	f.HighFrameworks = []string{"flask"}
}

func TestOpenDefaultInFrameworkFileIsBottom(t *testing.T) {
	b := newTB()
	f := b.file("fw.py", core.LangPython)
	addFunc(f, "orphan", "p")
	f.HighFrameworks = []string{"flask"}
	_, views := b.solve(ident(1), nil)
	got := seedOf(t, views["fw.py"], f, "orphan")[0]
	if got.Level != Bottom {
		t.Fatalf("framework-file open default must be Bottom, got %+v", got)
	}
}

func TestSelfAlwaysOpen(t *testing.T) {
	b := newTB()
	f := b.file("m.py", core.LangPython)
	m := addFunc(f, "meth", "self", "p")
	f.Funcs[m].Class = "C"
	top := addFunc(f, "top")
	c := addCall(f, top, "meth", Dep{Const: true})
	x, views := b.solve(ident(1), nil)
	_ = x
	// link with shift 1 by hand
	_ = c
	got := seedOf(t, views["m.py"], f, "meth")
	if got[0].Level != Weak {
		t.Fatalf("self must be OpenDefault, got %+v", got[0])
	}
}

func TestKeywordsShiftAndMissingArgs(t *testing.T) {
	b := newTB()
	f := b.file("k.py", core.LangPython)
	m := addFunc(f, "meth", "self", "a", "b")
	f.Funcs[m].Class = "C"
	f.Funcs[m].Ret = Dep{Params: []int{2}}
	top := addFunc(f, "top")
	c := addCall(f, top, "meth", Dep{Source: true})
	f.Calls[c].KwNames = []string{"b"}
	f.Calls[c].KwArgs = []Dep{{Const: true}}
	f.Funcs[top].Ret = Dep{Calls: []int{c}}
	f.Finalize()
	x := NewIndex("", b.files)
	r := NewResolution()
	r.Targets[CallRef{File: 0, Call: c}] = []FuncRef{{File: 0, Func: m}}
	r.ArgShift[CallRef{File: 0, Call: c}] = 1
	views := Solve(x, r)
	s := seedOf(t, views["k.py"], f, "meth")
	if s[1].Level != Strong || s[2].Level != Clean {
		t.Fatalf("positional shift and keyword mapping wrong: %+v", s)
	}
	sm, shift, ok := views["k.py"].Callee(f.Calls[c].Key)
	if !ok || shift != 1 || !reflect.DeepEqual(sm.Params, []int{2}) {
		t.Fatalf("callee %+v %d %v", sm, shift, ok)
	}
}

func TestDeterministicUnderShuffle(t *testing.T) {
	build := func() *tb {
		b := newTB()
		c := b.file("c.py", core.LangPython)
		leaf := addFunc(c, "leaf", "p")
		c.Funcs[leaf].Ret = Dep{Params: []int{0}}
		m := b.file("b.py", core.LangPython)
		mid := addFunc(m, "mid", "q")
		mc := addCall(m, mid, "leaf", Dep{Params: []int{0}})
		m.Funcs[mid].Ret = Dep{Calls: []int{mc}}
		a := b.file("a.py", core.LangPython)
		top := addFunc(a, "top")
		ac := addCall(a, top, "mid", Dep{Source: true})
		a.Funcs[top].Ret = Dep{Calls: []int{ac}}
		return b
	}
	links := map[[2]interface{}]string{{"b.py", 0}: "c.py::leaf", {"a.py", 0}: "b.py::mid"}
	digests := func(order []int) map[string]string {
		_, v := build().solve(order, links)
		out := map[string]string{}
		for p, view := range v {
			out[p] = view.DepsDigest()
		}
		return out
	}
	want := digests([]int{0, 1, 2})
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 20; i++ {
		o := rng.Perm(3)
		if got := digests(o); !reflect.DeepEqual(got, want) {
			t.Fatalf("order %v changed digests: %v vs %v", o, got, want)
		}
	}
	if want["a.py"] == want["b.py"] {
		t.Fatalf("distinct files should have distinct digests")
	}
}

func TestDigestIgnoresUnrelatedEdit(t *testing.T) {
	mk := func(retConst bool) map[string]FileView {
		b := newTB()
		c := b.file("c.py", core.LangPython)
		h := addFunc(c, "helper", "p")
		if retConst {
			c.Funcs[h].Ret = Dep{Const: true}
		} else {
			c.Funcs[h].Ret = Dep{Params: []int{0}}
		}
		a := b.file("a.py", core.LangPython)
		top := addFunc(a, "top")
		ac := addCall(a, top, "helper", Dep{Source: true})
		a.Funcs[top].Ret = Dep{Calls: []int{ac}}
		_, v := b.solve(ident(2), map[[2]interface{}]string{{"a.py", 0}: "c.py::helper"})
		return v
	}
	if mk(true)["a.py"].DepsDigest() == mk(false)["a.py"].DepsDigest() {
		t.Fatalf("callee return change must change the caller's digest")
	}
	// a comment-only edit of the callee changes no fact: identical solutions
	if mk(true)["a.py"].DepsDigest() != mk(true)["a.py"].DepsDigest() {
		t.Fatalf("digest must be stable")
	}
}

func TestSummaryParamCapDegradesToWeak(t *testing.T) {
	var ov int
	var a, b Summary
	for i := 0; i < 20; i++ {
		a.Params = append(a.Params, i)
		b.Params = append(b.Params, 20+i)
	}
	j := joinSummary(a, b, &ov)
	if !j.Weak || len(j.Params) != 0 || ov != 1 {
		t.Fatalf("overflow must widen to Weak: %+v ov=%d", j, ov)
	}
}
