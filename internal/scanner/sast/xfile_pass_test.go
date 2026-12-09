//go:build cgo

package sast

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/cache"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/walker"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// fakeView is a hand-built FileView: only the dependency digest matters here.
type fakeView struct{ digest string }

func (fakeView) ParamSeeds(string) ([]xfile.Fact, bool)   { return nil, false }
func (fakeView) Callee(string) (xfile.Summary, int, bool) { return xfile.Summary{}, 0, false }
func (fakeView) InheritedBases(string) []string           { return nil }
func (fakeView) InheritedFrameworks() []string            { return nil }
func (v fakeView) DepsDigest() string                     { return v.digest }

var returnRe = regexp.MustCompile("(?m)^\\s*return .*$")

// installFakeHooks wires an extractor that "summarises" a file as its return
// statements (comments and everything else do not count), and a solver that
// makes a.py depend on b.py.
func installFakeHooks(t *testing.T, extracted *atomic.Int32) {
	t.Helper()
	oldE, oldS := ExtractFactsHook, SolveHook
	t.Cleanup(func() { ExtractFactsHook, SolveHook = oldE, oldS })
	ExtractFactsHook = func(f *ir.IRFile, rel string, _ symboltable.SymbolTable) *xfile.FileFacts {
		extracted.Add(1)
		src, _ := os.ReadFile(f.Path)
		rets := returnRe.FindAllString(string(src), -1)
		ff := &xfile.FileFacts{Path: rel, Lang: f.Language, ValueRefs: rets}
		ff.Finalize()
		return ff
	}
	SolveHook = func(x *xfile.ProjectIndex, _ *xfile.Resolution) map[string]xfile.FileView {
		out := map[string]xfile.FileView{}
		for _, f := range x.Files {
			d := f.Digest
			if f.Path == "a.py" {
				if b, _, ok := x.File("b.py"); ok {
					d += b.Digest
				}
			}
			out[f.Path] = fakeView{digest: d}
		}
		return out
	}
}

type countingFindings struct {
	cache.FindingCache
	hits atomic.Int32
}

func (c *countingFindings) GetFindings(p string) ([]core.Finding, error) {
	c.hits.Add(1)
	return c.FindingCache.GetFindings(p)
}

func writeTree(t *testing.T, dir string, files map[string]string) []walker.FileEntry {
	t.Helper()
	var out []walker.FileEntry
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(files[n]), 0o644); err != nil {
			t.Fatal(err)
		}
		out = append(out, walker.FileEntry{Path: p})
	}
	return out
}

const calleeSrc = "def helper(x):\n    # note\n    return x\n"
const callerSrc = "import os\nfrom b import helper\n\ndef run(q):\n    return helper(q)\n\nos.system(input())\n"

func openMgr(t *testing.T, dir string) *cache.Manager {
	t.Helper()
	m, err := cache.Open(filepath.Join(dir, ".zerostrike", "cache"), cache.Meta{
		FormatVersion: cache.FormatVersion, EngineVersion: "t", RuleSetHash: "t",
		IRSchemaVersion: ir.SchemaVersion, SummarySchemaVersion: xfile.SchemaVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sig(fs []core.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID+"|"+f.Location.File+"|"+f.Fingerprint)
	}
	sort.Strings(out)
	return out
}

func scanOnce(t *testing.T, dir string, files []walker.FileEntry, fc cache.FindingCache, ac cache.ASTCache, sc cache.SummaryCache, on bool) []core.Finding {
	t.Helper()
	s := NewWithOptions(loadAllEmbeddedRules(t), dir, fc, ac, false, 2, Options{CrossFile: on, Summaries: sc})
	fs, _, err := s.Scan(context.Background(), files)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestCrossFileOffIdentical(t *testing.T) {
	var n atomic.Int32
	installFakeHooks(t, &n)
	dir := t.TempDir()
	files := writeTree(t, dir, map[string]string{"a.py": callerSrc, "b.py": calleeSrc})
	n2 := cache.NoopCache{}
	off := scanOnce(t, dir, files, n2, cache.NoopASTCache{}, nil, false)
	if n.Load() != 0 {
		t.Fatalf("extractor ran %d times with cross-file off", n.Load())
	}
	// Hooks absent: cross-file "on" degrades to off.
	ExtractFactsHook, SolveHook = nil, nil
	noHooks := scanOnce(t, dir, files, n2, cache.NoopASTCache{}, nil, true)
	a, b := sig(off), sig(noHooks)
	if len(a) == 0 {
		t.Fatal("fixture produced no findings")
	}
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("off vs on-without-hooks differ:\n%v\n%v", a, b)
	}
}

func TestNoCacheTwoPass(t *testing.T) {
	var n atomic.Int32
	installFakeHooks(t, &n)
	dir := t.TempDir()
	files := writeTree(t, dir, map[string]string{"a.py": callerSrc, "b.py": calleeSrc})
	on := scanOnce(t, dir, files, cache.NoopCache{}, cache.NoopASTCache{}, nil, true)
	if n.Load() != 2 {
		t.Fatalf("pass 1 extracted %d files, want 2", n.Load())
	}
	off := scanOnce(t, dir, files, cache.NoopCache{}, cache.NoopASTCache{}, nil, false)
	if strings.Join(sig(on), "\n") != strings.Join(sig(off), "\n") {
		t.Fatalf("neutral views changed findings:\n%v\n%v", sig(on), sig(off))
	}
}

func TestDepsDigestInvalidates(t *testing.T) {
	var n atomic.Int32
	installFakeHooks(t, &n)
	dir := t.TempDir()
	files := writeTree(t, dir, map[string]string{"a.py": callerSrc, "b.py": calleeSrc})
	m := openMgr(t, dir)
	fc := &countingFindings{FindingCache: m.Findings}

	scanOnce(t, dir, files, fc, m.AST, m.Summaries, true)
	if fc.hits.Load() != 0 {
		t.Fatalf("cold run hit the cache %d times", fc.hits.Load())
	}
	scanOnce(t, dir, files, fc, m.AST, m.Summaries, true)
	if fc.hits.Load() != 2 {
		t.Fatalf("warm run hits = %d, want 2", fc.hits.Load())
	}

	// Comment-only edit of the callee: b recomputes, the caller stays cached.
	fc.hits.Store(0)
	files = writeTree(t, dir, map[string]string{"b.py": strings.Replace(calleeSrc, "# note", "# other note", 1)})
	all := []walker.FileEntry{{Path: filepath.Join(dir, "a.py")}, files[0]}
	scanOnce(t, dir, all, fc, m.AST, m.Summaries, true)
	if fc.hits.Load() != 1 {
		t.Fatalf("after comment edit hits = %d, want 1 (caller cached)", fc.hits.Load())
	}

	// Return-expression edit: the caller's digest changes, so it recomputes too.
	fc.hits.Store(0)
	files = writeTree(t, dir, map[string]string{"b.py": strings.Replace(calleeSrc, "return x", "return 'k'", 1)})
	all = []walker.FileEntry{{Path: filepath.Join(dir, "a.py")}, files[0]}
	scanOnce(t, dir, all, fc, m.AST, m.Summaries, true)
	if fc.hits.Load() != 0 {
		t.Fatalf("after return edit hits = %d, want 0", fc.hits.Load())
	}
}
