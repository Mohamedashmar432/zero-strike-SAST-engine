//go:build cgo

package taint_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	javap "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/java"
	jsp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	pyp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
	tsp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/typescript"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
)

// TestExtractFactsRepos is the WP4 acceptance driver: set ZS_XF_REPOS to a
// path-list of source trees; extraction must not panic and stay under 2 s per
// 1,000 files (parsing excluded from the timed section).
func TestExtractFactsRepos(t *testing.T) {
	roots := os.Getenv("ZS_XF_REPOS")
	if roots == "" {
		t.Skip("ZS_XF_REPOS not set")
	}
	type parsed struct {
		f   *ir.IRFile
		rel string
	}
	var files []parsed
	for _, root := range filepath.SplitList(roots) {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			src, rerr := os.ReadFile(p)
			if rerr != nil {
				return nil
			}
			var f *ir.IRFile
			switch strings.ToLower(filepath.Ext(p)) {
			case ".py":
				f, _, _ = pyp.NewIRBuilder().Build(p, src)
			case ".js", ".jsx":
				f, _, _ = jsp.NewIRBuilder().Build(p, src)
			case ".ts", ".tsx":
				f, _, _ = tsp.NewIRBuilder().Build(p, src)
			case ".java":
				f, _, _ = javap.NewIRBuilder().Build(p, src)
			}
			if f != nil {
				files = append(files, parsed{f, filepath.ToSlash(p)})
			}
			return nil
		})
	}
	syms := make([]symboltable.SymbolTable, len(files))
	t0 := time.Now()
	for i, p := range files {
		syms[i] = symboltable.NewBuilder().Build(p.f)
	}
	t.Logf("symbol tables: %v", time.Since(t0))
	start := time.Now()
	for i, p := range files {
		taint.ExtractFacts(p.f, p.rel, syms[i])
	}
	el := time.Since(start)
	t.Logf("extracted %d files in %v", len(files), el)
	if len(files) >= 100 && el.Seconds() > 2*float64(len(files))/1000 {
		t.Errorf("extraction too slow: %v for %d files", el, len(files))
	}
}
