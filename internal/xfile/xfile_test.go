package xfile

import (
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func allFacts() []Fact {
	var out []Fact
	for l := Bottom; l <= Strong; l++ {
		for r := Bottom; r <= Strong; r++ {
			for _, e := range []uint16{0, 1, 3} {
				for _, x := range []bool{false, true} {
					f := Fact{Level: l, Res: r, Except: e, XFile: x}
					if r < Weak {
						f.Except = 0
					}
					out = append(out, f)
				}
			}
		}
	}
	return out
}

func TestJoinLaws(t *testing.T) {
	fs := allFacts()
	for _, a := range fs {
		if a.Join(a) != a {
			t.Fatalf("not idempotent: %+v -> %+v", a, a.Join(a))
		}
		for _, b := range fs {
			if a.Join(b) != b.Join(a) {
				t.Fatalf("not commutative: %+v %+v", a, b)
			}
		}
	}
	for i := 0; i < len(fs); i += 3 {
		for j := 0; j < len(fs); j += 5 {
			for k := 0; k < len(fs); k += 7 {
				a, b, c := fs[i], fs[j], fs[k]
				if a.Join(b).Join(c) != a.Join(b.Join(c)) {
					t.Fatalf("not associative: %+v %+v %+v", a, b, c)
				}
			}
		}
	}
}

func TestSummaryApply(t *testing.T) {
	strong := Fact{Level: Strong}
	clean := Fact{Level: Clean}
	cases := []struct {
		name string
		s    Summary
		args []Fact
		same bool
		want Fact
	}{
		{"const", Summary{Const: true}, []Fact{strong}, false, Fact{Level: Clean}},
		{"src same file", Summary{Src: true}, nil, true, Fact{Level: Strong}},
		{"src cross file", Summary{Src: true}, nil, false, Fact{Level: Strong, XFile: true}},
		{"param strong", Summary{Params: []int{0}}, []Fact{strong}, true, Fact{Level: Strong}},
		{"param clean", Summary{Params: []int{0}}, []Fact{clean}, false, Fact{Level: Clean}},
		{"missing arg weak", Summary{Params: []int{2}}, []Fact{strong}, true, Fact{Level: Weak}},
		{"weak", Summary{Weak: true}, nil, true, Fact{Level: Weak}},
		{"summary xfile", Summary{Src: true, XFile: true}, nil, true, Fact{Level: Strong, XFile: true}},
		{"sanitizer split", Summary{Params: []int{1}, San: &SanSummary{Kinds: 4, Params: []int{0}}},
			[]Fact{strong, clean}, true, Fact{Level: Clean, Res: Strong, Except: 4}},
		{"sanitizer + raw", Summary{Params: []int{1}, San: &SanSummary{Kinds: 4, Params: []int{0}}},
			[]Fact{clean, strong}, true, Fact{Level: Strong}},
		{"empty", Summary{}, nil, true, Fact{}},
	}
	for _, tc := range cases {
		if got := tc.s.Apply(tc.args, tc.same); got != tc.want {
			t.Errorf("%s: got %+v want %+v", tc.name, got, tc.want)
		}
	}
}

func sampleFacts(shuffled bool) *FileFacts {
	f := &FileFacts{
		Path: "a.py", Lang: core.LangPython,
		Imports:   []Import{{Local: "a", Source: "x", Line: 1}, {Local: "b", Source: "y", Line: 2}},
		Exports:   []Export{{Name: "f", Local: "f"}, {Name: "g", Local: "g"}},
		ValueRefs: []string{"b", "a", "a"},
		Funcs:     []Func{{ID: "a.py::f", Ret: Dep{Params: []int{1, 0, 1}}}},
		Classes:   []Class{{Key: "1:1-2:2", Name: "A", Methods: []int{0}}, {Key: "3:1-4:2", Name: "B"}},
	}
	if shuffled {
		f.Imports[0], f.Imports[1] = f.Imports[1], f.Imports[0]
		f.Exports[0], f.Exports[1] = f.Exports[1], f.Exports[0]
		f.ValueRefs = []string{"a", "b"}
		f.Classes[0], f.Classes[1] = f.Classes[1], f.Classes[0]
	}
	return f
}

func TestFinalizeStableDigest(t *testing.T) {
	a, b := sampleFacts(false), sampleFacts(true)
	a.Finalize()
	b.Finalize()
	if a.Digest == "" || a.Digest != b.Digest {
		t.Fatalf("digest differs: %q %q", a.Digest, b.Digest)
	}
	if !reflect.DeepEqual(a.Funcs[0].Ret.Params, []int{0, 1}) {
		t.Fatalf("params not sorted unique: %v", a.Funcs[0].Ret.Params)
	}
	c := sampleFacts(false)
	c.Funcs[0].Name = "changed"
	c.Finalize()
	if c.Digest == a.Digest {
		t.Fatal("digest ignores content")
	}
}

func TestNewIndexSorted(t *testing.T) {
	x := NewIndex("/r", []*FileFacts{{Path: "b.py"}, nil, {Path: "a.py"}, {Path: "c.py"}})
	if len(x.Files) != 3 || x.Files[0].Path != "a.py" || x.Files[2].Path != "c.py" {
		t.Fatalf("not sorted: %v", x.Files)
	}
	if f, i, ok := x.File("b.py"); !ok || i != 1 || f.Path != "b.py" {
		t.Fatal("lookup failed")
	}
	if _, _, ok := x.File("zz"); ok {
		t.Fatal("unexpected hit")
	}
}

func TestMergeDeterministic(t *testing.T) {
	k := CallRef{0, 1}
	a, b := NewResolution(), NewResolution()
	a.Targets[k] = []FuncRef{{1, 2}, {0, 1}}
	b.Targets[k] = []FuncRef{{0, 1}, {2, 0}}
	a.External[CallRef{0, 2}] = true
	b.NewOf[CallRef{1, 1}] = ClassRef{1, 0}
	r1, r2 := NewResolution(), NewResolution()
	r1.Merge(a)
	r1.Merge(b)
	r2.Merge(b)
	r2.Merge(a)
	if !reflect.DeepEqual(r1, r2) {
		t.Fatalf("merge order matters:\n%+v\n%+v", r1, r2)
	}
	if got := r1.Targets[k]; !reflect.DeepEqual(got, []FuncRef{{0, 1}, {1, 2}, {2, 0}}) {
		t.Fatalf("targets: %v", got)
	}
}

func TestResolveAllAndNodeKey(t *testing.T) {
	Register(core.LangPython, func(*ProjectIndex) *Resolution {
		r := NewResolution()
		r.External[CallRef{0, 0}] = true
		return r
	})
	r := ResolveAll(NewIndex("", nil))
	if !r.External[CallRef{0, 0}] {
		t.Fatal("registered resolver not run")
	}
	if got := NodeKey(core.Location{StartLine: 1, StartCol: 2, EndLine: 3, EndCol: 4}); got != "1:2-3:4" {
		t.Fatal(got)
	}
}
