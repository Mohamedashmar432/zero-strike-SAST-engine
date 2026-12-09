//go:build cgo

package sast

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/cache"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/fwdetect"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/walker"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// Phase 2 cross-file pipeline hooks. The fact extractor (taint.ExtractFacts,
// WP4) and the solver (xfile.Solve, WP9) live in packages that are integrated
// separately, so the driver reaches them through these variables; the
// integrator assigns them (for example from an init in a file that imports
// both). While either is nil, cross-file mode behaves exactly like off.
var (
	// ExtractFactsHook is taint.ExtractFacts: nil result means "no facts for
	// this file" (unsupported language).
	ExtractFactsHook func(file *ir.IRFile, rel string, symbols symboltable.SymbolTable) *xfile.FileFacts
	// SolveHook is xfile.Solve: views keyed by relative path; absent = no facts.
	SolveHook func(x *xfile.ProjectIndex, r *xfile.Resolution) map[string]xfile.FileView
)

// crossFileActive reports whether Scan should run the two-pass pipeline.
func (s *SASTScanner) crossFileActive() bool {
	return s.crossFile && !s.legacy && ExtractFactsHook != nil && SolveHook != nil
}

func hasFactsLang(l core.Language) bool {
	switch l {
	case core.LangPython, core.LangJavaScript, core.LangTypeScript, core.LangJava:
		return true
	}
	return false
}

// crossFilePass is pass 1: per-file facts (IR dropped), then resolve and
// solve. It returns the view per input index (nil entries = no view) and info
// diagnostics. It never fails: any per-file problem yields no facts for that
// file, which behaves as today.
func (s *SASTScanner) crossFilePass(ctx context.Context, files []walker.FileEntry) ([]xfile.FileView, []analyzer.Diagnostic) {
	facts := make([]*xfile.FileFacts, len(files))
	queue := make(chan int, len(files))
	for i := range files {
		queue <- i
	}
	close(queue)

	n := s.workers
	if n <= 0 {
		n = runtime.NumCPU()
	}
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range queue {
				if ctx.Err() != nil {
					return
				}
				facts[i] = s.extractFileFacts(ctx, files[i])
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, nil
	}

	var present []*xfile.FileFacts
	var nFuncs, nCalls int
	for _, f := range facts {
		if f != nil {
			present = append(present, f)
			nFuncs += len(f.Funcs)
			nCalls += len(f.Calls)
		}
	}
	if len(present) == 0 {
		return nil, nil
	}
	idx := xfile.NewIndex(s.rootPath, present)
	idx.ConfigFiles = loadConfigFiles(s.rootPath, present)
	res := xfile.ResolveAll(idx)
	byPath := SolveHook(idx, res)

	views := make([]xfile.FileView, len(files))
	for i, f := range facts {
		if f == nil {
			continue
		}
		if v, ok := byPath[f.Path]; ok && v != nil {
			views[i] = v
		}
	}

	diags := []analyzer.Diagnostic{{
		Severity: "info",
		Message:  fmt.Sprintf("cross-file: %d files, %d functions, %d call sites in facts", len(present), nFuncs, nCalls),
	}}
	if d, ok := any(idx).(interface{ Diagnostics() []string }); ok {
		for _, m := range d.Diagnostics() {
			diags = append(diags, analyzer.Diagnostic{Severity: "info", Message: m})
		}
	}
	return views, diags
}

// extractFileFacts builds one file's facts: summary-cache hit, else parse (AST
// cache aware), frameworks, symbol table and the extractor. The IR is dropped
// on return. Any error or panic means "no facts".
func (s *SASTScanner) extractFileFacts(ctx context.Context, entry walker.FileEntry) (out *xfile.FileFacts) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	source, err := os.ReadFile(entry.Path)
	if err != nil {
		return nil
	}
	lang := s.det.Detect(entry.Path, source)
	if !lang.IsKnown() || !hasFactsLang(lang) {
		return nil
	}
	rel := s.relPath(entry.Path)
	contentHash := sha256Hex(source)

	var detected []fwdetect.Detected
	if s.fw != nil {
		detected = s.fw.Detect(entry.Path, lang, source)
	}
	summaries := s.summaries
	if summaries == nil {
		summaries = cache.NoopSummaryCache{}
	}
	// Facts embed the relative path, so identical bytes at another path are a miss.
	if f, ok := summaries.Get(contentHash); ok && f != nil && f.Path == rel {
		return f
	}

	irFile, _, err := s.loadOrBuildIR(ctx, entry.Path, lang, source, contentHash)
	if err != nil || irFile == nil {
		return nil
	}
	irFile.Frameworks = fwdetect.HighHits(detected)
	irFile.FrameworksMedium = fwdetect.MediumHits(detected)
	f := ExtractFactsHook(irFile, rel, symboltable.NewBuilder().Build(irFile))
	if f == nil {
		return nil
	}
	f.Path = rel
	f.Finalize()
	_ = summaries.Put(contentHash, f)
	return f
}

// applyView folds the cross-file view's inherited framework and base-class
// evidence into the IR before analysis. A nil view changes nothing.
func applyView(irFile *ir.IRFile, view xfile.FileView) {
	if view == nil || irFile == nil {
		return
	}
	if names := view.InheritedFrameworks(); len(names) > 0 {
		have := map[string]bool{}
		for _, h := range irFile.Frameworks {
			have[h.Name] = true
		}
		sorted := append([]string(nil), names...)
		sort.Strings(sorted)
		for _, n := range sorted {
			if !have[n] {
				have[n] = true
				irFile.Frameworks = append(irFile.Frameworks, ir.FrameworkHit{Name: n, Evidence: []string{"cross-file"}})
			}
		}
	}
	if irFile.Root == nil {
		return
	}
	ir.Walk(irFile.Root, func(n *ir.IRNode) bool {
		if n.Kind != ir.NodeKindClass {
			return true
		}
		extra := view.InheritedBases(xfile.NodeKey(n.Location))
		if len(extra) == 0 {
			return true
		}
		cur, _ := n.Attrs["bases"].([]string)
		have := map[string]bool{}
		for _, b := range cur {
			have[b] = true
		}
		merged := append([]string(nil), cur...)
		for _, b := range extra {
			if !have[b] {
				have[b] = true
				merged = append(merged, b)
			}
		}
		if n.Attrs == nil {
			n.Attrs = map[string]any{}
		}
		n.Attrs["bases"] = merged
		return true
	})
}

// loadConfigFiles reads tsconfig.json, jsconfig.json and package.json from the
// root and from every directory holding a JS/TS file (root-relative, forward
// slashes). Read errors skip the file: no config means no alias resolution.
func loadConfigFiles(root string, facts []*xfile.FileFacts) map[string][]byte {
	dirs := map[string]bool{"": true}
	for _, f := range facts {
		d := filepath.ToSlash(filepath.Dir(f.Path))
		for d != "." && d != "/" && d != "" && !dirs[d] {
			dirs[d] = true
			d = filepath.ToSlash(filepath.Dir(d))
		}
	}
	out := map[string][]byte{}
	for d := range dirs {
		for _, name := range []string{"tsconfig.json", "jsconfig.json", "package.json"} {
			rel := name
			if d != "" {
				rel = d + "/" + name
			}
			b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if err == nil && len(b) <= 1<<20 {
				out[rel] = b
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
