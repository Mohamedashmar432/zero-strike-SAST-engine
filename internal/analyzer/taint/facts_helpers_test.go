//go:build cgo

package taint_test

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	javap "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/java"
	jsp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	pyp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
	tsp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/typescript"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

func extract(t *testing.T, f *ir.IRFile, err error) *xfile.FileFacts {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	facts := taint.ExtractFacts(f, "m", symboltable.NewBuilder().Build(f))
	if facts == nil {
		t.Fatal("ExtractFacts returned nil")
	}
	return facts
}

func pyFacts(t *testing.T, src string) *xfile.FileFacts {
	t.Helper()
	f, _, err := pyp.NewIRBuilder().Build("m.py", []byte(src))
	return extract(t, f, err)
}

func jsFacts(t *testing.T, src string) *xfile.FileFacts {
	t.Helper()
	f, _, err := jsp.NewIRBuilder().Build("m.js", []byte(src))
	return extract(t, f, err)
}

func tsFacts(t *testing.T, src string) *xfile.FileFacts {
	t.Helper()
	f, _, err := tsp.NewIRBuilder().Build("m.ts", []byte(src))
	return extract(t, f, err)
}

func javaFacts(t *testing.T, src string) *xfile.FileFacts {
	t.Helper()
	f, _, err := javap.NewIRBuilder().Build("M.java", []byte(src))
	return extract(t, f, err)
}

func funcNamed(t *testing.T, f *xfile.FileFacts, name string) (int, xfile.Func) {
	t.Helper()
	for i, fn := range f.Funcs {
		if fn.Name == name {
			return i, fn
		}
	}
	t.Fatalf("no function %q in %v", name, f.Funcs)
	return -1, xfile.Func{}
}

func callNamed(t *testing.T, f *xfile.FileFacts, callee string) (int, xfile.CallSite) {
	t.Helper()
	for i, c := range f.Calls {
		if c.Callee == callee {
			return i, c
		}
	}
	t.Fatalf("no call %q", callee)
	return -1, xfile.CallSite{}
}

func ints(a ...int) []int { return a }

// TestFactsDeterministic extracts the same source twice and requires equal digests.
func TestFactsDeterministic(t *testing.T) {
	src := "import os\nclass A(B):\n    def f(self, a, b):\n        if b:\n            a = a + request.args.get('x')\n        return self.r.g(a, k=b)\n"
	if pyFacts(t, src).Digest != pyFacts(t, src).Digest {
		t.Error("digest differs between runs")
	}
}
