//go:build cgo

package sast

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/cache"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/detector"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/engine"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/findings"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/fwdetect"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/langreg"
	htmlparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/html"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/rules"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/suppress"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/walker"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"

	// Blank imports run each language package's init() registration with
	// langreg. Linking the (CGo) SAST scanner links its languages, so every
	// consumer — the CLI binary and test binaries alike — gets a populated
	// registry without wiring it up itself.
	_ "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/csharp"
	_ "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/golang"
	_ "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/java"
	_ "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	_ "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/php"
	_ "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
	_ "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/typescript"
)

// SASTScanner runs rule-based pattern matching over AST IR.
type SASTScanner struct {
	eng          engine.Engine
	ruleIndex    *engine.RuleIndex
	det          detector.Detector
	rootPath     string
	findingCache cache.FindingCache
	astCache     cache.ASTCache
	enableGraphs bool
	workers      int
	// legacy disables the precision refinements (Options.Precision == "legacy").
	legacy bool
	// fw holds the scan's manifest evidence and framework tallies; built by
	// Scan from the file list, nil before the first Scan.
	fw *fwdetect.Detector
	// crossFile runs the two-pass cross-file pipeline (Phase 2); summaries
	// caches pass-1 facts by content hash.
	crossFile bool
	summaries cache.SummaryCache
}

// New creates a SASTScanner from a pre-validated rule set. findingCache and
// astCache are consulted/written on every processed file; pass
// cache.NoopCache{}/cache.NoopASTCache{} to disable caching (e.g. --no-cache).
// enableGraphs opts into CFG/DFG-based path-sensitive taint reporting (see
// internal/analyzer.New).
//
// workers caps the per-file goroutines; 0 means runtime.NumCPU(). It is the
// scan's --workers value: this stage holds a tree-sitter parser and a whole
// file's AST per goroutine, so NumCPU on a many-core host against a large repo
// is the difference between a scan and an OOM kill in a memory-capped
// container. Ignoring the flag here made --workers a no-op for the only stage
// whose memory use it was meant to bound.
func New(allRules []*rules.Rule, rootPath string, findingCache cache.FindingCache, astCache cache.ASTCache, enableGraphs bool, workers int) *SASTScanner {
	return NewWithOptions(allRules, rootPath, findingCache, astCache, enableGraphs, workers, Options{})
}

// Options tunes the SAST scanner.
type Options struct {
	// Precision is "" or "default" (precision refinements on) or "legacy"
	// (revision-12 behaviour).
	Precision string
	// CrossFile enables project-wide cross-file facts (Phase 2); off by default.
	CrossFile bool
	// Summaries caches cross-file facts by content hash; nil means no caching
	// (--no-cache).
	Summaries cache.SummaryCache
}

// NewWithOptions is New plus Options.
func NewWithOptions(allRules []*rules.Rule, rootPath string, findingCache cache.FindingCache, astCache cache.ASTCache, enableGraphs bool, workers int, opts Options) *SASTScanner {
	legacy := opts.Precision == "legacy"
	return &SASTScanner{
		legacy:       legacy,
		eng:          engine.NewWithOptions(engine.Options{Legacy: legacy}),
		ruleIndex:    engine.BuildIndex(allRules),
		det:          detector.NewDetector(),
		rootPath:     rootPath,
		findingCache: findingCache,
		astCache:     astCache,
		enableGraphs: enableGraphs,
		workers:      workers,
		crossFile:    opts.CrossFile,
		summaries:    opts.Summaries,
	}
}

func (s *SASTScanner) Name() string { return "sast" }

func (s *SASTScanner) Accepts(entry walker.FileEntry) bool {
	// AssetData entries come from static/public/assets dirs, entered only so
	// the secrets scanner can read data files there — see FileEntry.AssetData.
	return !entry.IsBinary && !entry.AssetData
}

// Frameworks reports the frameworks detected during the last Scan, per
// framework and confidence; nil when none were.
func (s *SASTScanner) Frameworks() []fwdetect.Summary {
	if s.fw == nil {
		return nil
	}
	return s.fw.Summaries()
}

func (s *SASTScanner) Scan(ctx context.Context, files []walker.FileEntry) ([]core.Finding, []analyzer.Diagnostic, error) {
	// Manifests (.csproj, package.json, composer.json) are read once, up front:
	// they are the project-level half of framework detection.
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}
	s.fw = fwdetect.New(paths)

	type fileResult struct {
		fs    []core.Finding
		diags []analyzer.Diagnostic
	}

	results := make([]fileResult, len(files))

	// Pass 1 (cross-file only): facts for every file, then resolve and solve.
	// views stays nil when cross-file is off or no solver is wired, so pass 2
	// is exactly the single-file path.
	var views []xfile.FileView
	var passDiags []analyzer.Diagnostic
	if s.crossFileActive() {
		views, passDiags = s.crossFilePass(ctx, files)
	}

	fileQueue := make(chan int, len(files))
	for i := range files {
		fileQueue <- i
	}
	close(fileQueue)

	numWorkers := s.workers
	if numWorkers <= 0 {
		numWorkers = runtime.NumCPU()
	}
	var wg sync.WaitGroup
	for range numWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range fileQueue {
				if ctx.Err() != nil {
					return
				}
				var view xfile.FileView
				if views != nil {
					view = views[i]
				}
				fs, diags := s.processFile(ctx, files[i], view)
				results[i] = fileResult{fs: fs, diags: diags}
			}
		}()
	}
	wg.Wait()

	// Flatten in input order, never arrival order.
	var allFindings []core.Finding
	allDiags := passDiags
	for _, r := range results {
		allFindings = append(allFindings, r.fs...)
		allDiags = append(allDiags, r.diags...)
	}
	return allFindings, allDiags, nil
}

func (s *SASTScanner) processFile(ctx context.Context, entry walker.FileEntry, view xfile.FileView) ([]core.Finding, []analyzer.Diagnostic) {
	source, err := os.ReadFile(entry.Path)
	if err != nil {
		return nil, nil
	}

	contentHash := sha256Hex(source)

	// Framework detection is a function of the file's bytes plus the manifests
	// above it. Only the file-evidence ("high") half changes what the analysis
	// finds, so cached findings stay valid; the tally still wants every file.
	lang := s.det.Detect(entry.Path, source)
	var detected []fwdetect.Detected
	if lang.IsKnown() && s.fw != nil {
		detected = s.fw.Detect(entry.Path, lang, source)
	}

	// A cached finding set is valid only for the same cross-file dependency
	// digest ("" when cross-file is off for the file).
	digest := ""
	if view != nil {
		digest = view.DepsDigest()
	}

	// Finding-cache check: on a hit, skip language detection, parsing,
	// analysis, and matching entirely.
	//
	// NOTE: a finding-cache hit does NOT replay the original run's
	// build/analyze diagnostics (parse warnings, etc.) - only findings are
	// cached, not diagnostics. This is a deliberate, accepted simplification
	// (diagnostics are advisory, not correctness-critical), not an
	// oversight.
	//
	// NOTE: cached findings also carry Finding.ID from the run that produced
	// them, not a fresh uuid.New().String() for this run - deliberately, so
	// this cache doesn't need to rewrite every finding just to mint new IDs.
	// This is safe because ID is not this scanner's stable cross-run
	// identity: Fingerprint is (see core.Finding's doc comment), and nothing
	// downstream dedups/suppresses by ID.
	if e, ok := s.findingCache.Get(entry.Path); ok && e.SHA256 == contentHash && e.DepsDigest == digest {
		if cached, err := s.findingCache.GetFindings(entry.Path); err == nil {
			return cached, nil
		}
	}

	if !lang.IsKnown() {
		return nil, nil
	}

	irFile, warnings, err := s.loadOrBuildIR(ctx, entry.Path, lang, source, contentHash)
	var diags []analyzer.Diagnostic
	if err != nil {
		diags = append(diags, analyzer.Diagnostic{Severity: "error", Message: err.Error(), Location: &core.Location{File: entry.Path}})
		return nil, diags
	}
	for _, w := range warnings {
		diags = append(diags, analyzer.Diagnostic{Severity: "warning", Message: w, Location: &core.Location{File: entry.Path}})
	}

	irFile.Frameworks = fwdetect.HighHits(detected)
	irFile.FrameworksMedium = fwdetect.MediumHits(detected)
	applyView(irFile, view)

	// Analysis and matching always run, whether irFile came from the AST
	// cache or a fresh parse: rules (and therefore match results) may have
	// changed even though the file's content - and its cached AST - has not.
	analysisResult, err := s.newAnalyzerFor(view).Analyze(ctx, irFile)
	if err != nil {
		diags = append(diags, analyzer.Diagnostic{Severity: "error", Message: err.Error(), Location: &core.Location{File: entry.Path}})
		return nil, diags
	}

	mc := &engine.MatchContext{
		Index:   s.ruleIndex,
		File:    analysisResult,
		Project: &engine.Project{Root: s.rootPath},
		Browser: (lang == core.LangJavaScript || lang == core.LangTypeScript) &&
			engine.IsBrowserContext(s.relPath(entry.Path), source),
		Frameworks: fwdetect.AllNames(detected),
		Source:     source,
	}
	matchResults, err := s.eng.Match(ctx, mc)
	if err != nil {
		diags = append(diags, analyzer.Diagnostic{Severity: "error", Message: err.Error(), Location: &core.Location{File: entry.Path}})
		return nil, diags
	}

	fileFindings := make([]core.Finding, 0, len(matchResults))
	for _, mr := range matchResults {
		f := findings.BuildFinding(mr, mc, source)
		// Honour an inline suppression the author wrote on the flagged line.
		// Done here because this is the only point in the SAST path that has
		// both the finding and the file's raw bytes in hand. Safe to cache:
		// suppression is a pure function of file content, and the finding
		// cache is keyed on the content hash.
		if suppress.Suppressed(source, f.Location.StartLine, f.Location.EndLine, f.RuleID) {
			continue
		}
		// A file in a production path whose content is unit-test code (framework
		// import AND test marker) is demoted to the quality tier, never dropped.
		if !s.legacy && entry.Role != walker.RoleTest && f.Tier.IsDefault() && walker.ContentLooksLikeTest(lang, source) {
			f.Tier = core.TierQuality
			if f.Metadata == nil {
				f.Metadata = map[string]string{}
			}
			f.Metadata["role"] = "test"
		} else if !s.legacy && entry.Role != walker.RoleTest && f.Tier.IsDefault() && walker.ContentLooksLikeTool(lang, source, highFrameworkNames(irFile.Frameworks), walker.HasToolDirSegment(s.relPath(entry.Path))) {
			// A CLI tool or dev script (no request source, no web framework, two
			// content signals): demoted to the quality tier, never dropped.
			f.Tier = core.TierQuality
			if f.Metadata == nil {
				f.Metadata = map[string]string{}
			}
			f.Metadata["role"] = "tool"
		}
		fileFindings = append(fileFindings, f)
	}

	// HTML files additionally get their inline <script> bodies scanned with the
	// JavaScript rule pack, with finding locations rebased into this .html file.
	if lang == core.LangHTML {
		fileFindings = append(fileFindings, s.scanEmbeddedScripts(ctx, entry.Path, source)...)
	}

	// Write-through to the finding cache. PutRecord stores the Entry and its
	// Findings as a single atomic write - unlike calling Set and PutFindings
	// independently, it can never leave a fresh Entry paired with stale or
	// absent Findings. A write failure is ignored rather than failing the
	// scan: caching is strictly a performance optimization, never a
	// correctness requirement.
	_ = s.findingCache.PutRecord(cache.Entry{FilePath: entry.Path, SHA256: contentHash, DepsDigest: digest}, fileFindings)

	return fileFindings, diags
}

// scanEmbeddedScripts extracts each inline <script> body from an HTML document,
// parses it with the JavaScript builder, rebases its IR node locations to the
// script's position in the .html file, and runs the standard JS analysis +
// rule matching over it. This reuses the full JavaScript rule pack and taint
// model unchanged; only the location rebasing is HTML-specific. The full HTML
// source is passed to BuildFinding so snippets and reported locations both land
// on the real .html lines. Embedded scripts are re-parsed each scan (not
// separately AST-cached); the HTML file's own finding-cache entry still
// short-circuits unchanged files.
func (s *SASTScanner) scanEmbeddedScripts(ctx context.Context, path string, source []byte) []core.Finding {
	jsEntry, ok := langreg.Get(core.LangJavaScript)
	if !ok {
		return nil // JS parser not registered (e.g. CGO_ENABLED=0 build) — nothing to do
	}
	var out []core.Finding
	for _, blk := range htmlparser.ExtractScripts(source) {
		irFile, _, err := jsEntry.NewBuilder().Build(path, blk.JS)
		if err != nil || irFile == nil || irFile.Root == nil {
			continue
		}
		rebaseIR(irFile.Root, blk.StartLine, blk.StartCol)

		analysisResult, err := s.newAnalyzer().Analyze(ctx, irFile)
		if err != nil {
			continue
		}
		mc := &engine.MatchContext{
			Index:   s.ruleIndex,
			File:    analysisResult,
			Project: &engine.Project{Root: s.rootPath},
			// An inline <script> in an HTML document always runs in the
			// browser.
			Browser: true,
		}
		matchResults, err := s.eng.Match(ctx, mc)
		if err != nil {
			continue
		}
		for _, mr := range matchResults {
			out = append(out, findings.BuildFinding(mr, mc, source))
		}
	}
	return out
}

func (s *SASTScanner) newAnalyzer() analyzer.Analyzer { return s.newAnalyzerFor(nil) }

func (s *SASTScanner) newAnalyzerFor(view xfile.FileView) analyzer.Analyzer {
	return analyzer.NewWithOptions(analyzer.Options{EnableGraphs: s.enableGraphs, Legacy: s.legacy, XFile: view})
}

// relPath returns path relative to the scan root (slash-separated), falling
// back to path itself. Context heuristics that look at directory names must
// not see the directories above the scanned project.
func (s *SASTScanner) relPath(path string) string {
	if rel, err := filepath.Rel(s.rootPath, path); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}

// rebaseIR shifts every node's Location from script-fragment coordinates to
// coordinates within the enclosing HTML file: fragment line 1 maps to the
// script body's start line, and the start-column offset applies only to nodes
// on fragment line 1 (later lines begin at column 0 of the HTML file).
func rebaseIR(n *ir.IRNode, startLine, startCol int) {
	if n == nil {
		return
	}
	loc := &n.Location
	if loc.StartLine >= 1 {
		if loc.StartLine == 1 {
			loc.StartCol += startCol
		}
		if loc.EndLine == 1 {
			loc.EndCol += startCol
		}
		loc.StartLine += startLine - 1
		loc.EndLine += startLine - 1
	}
	for _, c := range n.Children {
		rebaseIR(c, startLine, startCol)
	}
}

// loadOrBuildIR returns the IR for path, preferring the AST cache over a
// fresh parse when contentHash matches a stored entry. A corrupted or
// unusable AST cache entry (bad JSON, a schema mismatch that fails to
// rebuild, etc.) degrades to a fresh parse rather than failing the file -
// the AST cache is a performance optimization, never a correctness
// requirement.
func (s *SASTScanner) loadOrBuildIR(ctx context.Context, path string, lang core.Language, source []byte, contentHash string) (*ir.IRFile, []string, error) {
	if data, ok := s.astCache.GetIR(path, contentHash); ok {
		if irFile, ok := decodeCachedIR(data, lang, path); ok {
			return irFile, nil, nil
		}
		// Corrupted/incompatible cache entry: fall through to a fresh parse.
	}

	irFile, warnings, err := s.buildIR(ctx, path, lang, source)
	if err != nil {
		return nil, warnings, err
	}

	// Write-through to the AST cache. A write failure is ignored rather than
	// failing the scan, for the same reason as the finding-cache write above.
	// A no-op cache (--no-cache) would discard the bytes, so skip the JSON
	// encode entirely (it was ~2% of a no-cache scan, once per pass).
	if _, noop := s.astCache.(cache.NoopASTCache); noop {
		return irFile, warnings, nil
	}
	if data, ok := encodeIR(irFile); ok {
		_ = s.astCache.SetIR(path, contentHash, data)
	}

	return irFile, warnings, nil
}

// buildIR dispatches to the registered language builder. The ctx parameter is
// currently unused (builders parse with context.Background() internally); it
// is kept to avoid call-site churn and for a future context-aware Build.
func (s *SASTScanner) buildIR(ctx context.Context, path string, lang core.Language, source []byte) (*ir.IRFile, []string, error) {
	_ = ctx
	entry, ok := langreg.Get(lang)
	if !ok {
		return nil, nil, fmt.Errorf("no parser registered for language %s", lang)
	}
	irFile, buildWarnings, buildErr := entry.NewBuilder().Build(path, source)
	warnings := make([]string, len(buildWarnings))
	for i, w := range buildWarnings {
		warnings[i] = w.Message
	}
	return irFile, warnings, buildErr
}

// highFrameworkNames lists the file-evidence (high-confidence) framework hits.
func highFrameworkNames(hits []ir.FrameworkHit) []string {
	var out []string
	for _, h := range hits {
		out = append(out, h.Name)
	}
	return out
}
