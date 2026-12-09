package cache

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

func sampleFacts() *xfile.FileFacts {
	f := &xfile.FileFacts{
		Path:      "pkg/a.py",
		Lang:      "python",
		ValueRefs: []string{"b", "a"},
		Funcs:     []xfile.Func{{ID: "pkg/a.py::f", Name: "f", Params: []string{"x"}, Ret: xfile.Dep{Params: []int{0}}}},
	}
	f.Finalize()
	return f
}

func TestSummaryCacheRoundTrip(t *testing.T) {
	c, err := NewDiskSummaryCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	in := sampleFacts()
	if _, ok := c.Get("abcdef"); ok {
		t.Fatal("unexpected hit on empty cache")
	}
	if err := c.Put("abcdef", in); err != nil {
		t.Fatal(err)
	}
	got, ok := c.Get("abcdef")
	if !ok {
		t.Fatal("miss after Put")
	}
	if got.Digest == "" || got.Digest != in.Digest {
		t.Fatalf("digest not restored: %q vs %q", got.Digest, in.Digest)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("round trip differs:\n%+v\n%+v", got, in)
	}
	// A corrupt record is a miss, never an error.
	if err := os.WriteFile(filepath.Join(c.root, "ab", "abcdef.json"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("abcdef"); ok {
		t.Fatal("corrupt record served")
	}
	if _, ok := (NoopSummaryCache{}).Get("abcdef"); ok {
		t.Fatal("noop hit")
	}
}

func TestCacheFormatBumpWipes(t *testing.T) {
	root := t.TempDir()
	meta := Meta{FormatVersion: FormatVersion, EngineVersion: "e", RuleSetHash: "r", IRSchemaVersion: 1, SummarySchemaVersion: 1}
	m, err := Open(root, meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Summaries.Put("abcdef", sampleFacts()); err != nil {
		t.Fatal(err)
	}
	if err := m.Findings.Set(Entry{FilePath: "x", SHA256: "h", DepsDigest: "d"}); err != nil {
		t.Fatal(err)
	}
	// Schema bump wipes summaries only.
	meta2 := meta
	meta2.SummarySchemaVersion = 2
	m, err = Open(root, meta2)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Summaries.Get("abcdef"); ok {
		t.Fatal("summaries survived a schema bump")
	}
	if e, ok := m.Findings.Get("x"); !ok || e.DepsDigest != "d" {
		t.Fatalf("findings should survive a summary schema bump: %+v %v", e, ok)
	}
	// A format bump wipes everything.
	if err := m.Summaries.Put("abcdef", sampleFacts()); err != nil {
		t.Fatal(err)
	}
	meta3 := meta2
	meta3.FormatVersion = FormatVersion + 1
	m, err = Open(root, meta3)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Summaries.Get("abcdef"); ok {
		t.Fatal("summaries survived a format bump")
	}
	if _, ok := m.Findings.Get("x"); ok {
		t.Fatal("findings survived a format bump")
	}
}
