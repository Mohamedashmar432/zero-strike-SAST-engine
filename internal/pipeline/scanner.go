package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/cache"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/detector"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/findings"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/fwdetect"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/langreg"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/rules"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/scanner"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/scanner/framework"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/scanner/sast"
	scascan "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/scanner/sca"
	iocscan "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/scanner/ioc"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/scanner/secrets"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/version"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/walker"
)

// ScanResult holds the results of a completed scan.
type ScanResult struct {
	Findings     []core.Finding
	Diagnostics  []scanDiagnostic
	FilesScanned int
	FilesSkipped int
	Suppressed   int // findings filtered by allowlist
	// TierExcluded counts hardening/quality-tier findings left out because
	// ScanConfig.IncludeHardening was off; TierExcludedByRule breaks the
	// count down by rule ID so a reader can see exactly what was held back.
	TierExcluded       int
	TierExcludedByRule map[string]int
	// Dependencies is the SCA scanner's full parsed inventory: nil when SCA was not enabled,
	// empty non-nil when it ran over no manifests.
	Dependencies []scascan.Dependency
	// Frameworks is what framework detection found, per framework and confidence; nil when none.
	Frameworks []fwdetect.Summary
}

type scanDiagnostic struct {
	File    string
	Message string
}

// ScanPipeline orchestrates the full scan lifecycle.
type ScanPipeline struct {
	config    ScanConfig
	walker    walker.Walker
	scanners  []scanner.Scanner
	collector findings.Collector
	dedup     findings.Deduplicator
	allowList *findings.AllowList
	sca       *scascan.SCAScanner // nil unless cfg.EnableSCA
	sast      *sast.SASTScanner
}

// New creates a ScanPipeline. Returns an error if rules fail to load or
// validate, or if an explicitly requested language has no registered parser
// (fail fast at startup instead of erroring per file mid-scan).
func New(cfg ScanConfig) (*ScanPipeline, error) {
	for _, lang := range cfg.Languages {
		if _, ok := langreg.Get(lang); !ok {
			return nil, fmt.Errorf("pipeline: unsupported language %s: no parser registered (CGo-less builds register no parsers)", lang)
		}
	}

	allRules, err := loadAllRules(cfg)
	if err != nil {
		return nil, fmt.Errorf("pipeline: load rules: %w", err)
	}

	v := rules.NewValidator()
	for _, r := range allRules {
		if errs := v.Validate(r); len(errs) > 0 {
			return nil, fmt.Errorf("pipeline: invalid rule %s: %v", r.ID, errs)
		}
	}

	ruleSetHash, err := rules.HashRuleSet(rulesFS(cfg), ruleDirsFor(cfg))
	if err != nil {
		return nil, fmt.Errorf("pipeline: hash rule set: %w", err)
	}
	if cfg.ExtraRulesDir != "" {
		// Fold the extra rules in so editing a custom rule invalidates the cache.
		extraHash, err := rules.HashRuleSet(os.DirFS(cfg.ExtraRulesDir), []string{"."})
		if err != nil {
			return nil, fmt.Errorf("pipeline: hash extra rules: %w", err)
		}
		sum := sha256.Sum256([]byte(ruleSetHash + "|extra|" + extraHash))
		ruleSetHash = hex.EncodeToString(sum[:])
	}

	if len(cfg.DisabledRules) > 0 || cfg.Precision != "" {
		disabled := append([]string(nil), cfg.DisabledRules...)
		sort.Strings(disabled)
		sum := sha256.Sum256([]byte(ruleSetHash + "|disabled|" + strings.Join(disabled, ",") + "|precision|" + cfg.Precision))
		ruleSetHash = hex.EncodeToString(sum[:])
	}

	crossFile := cfg.CrossFile != "off" && cfg.Precision != "legacy"
	if crossFile {
		sum := sha256.Sum256([]byte(ruleSetHash + "|xfile|on"))
		ruleSetHash = hex.EncodeToString(sum[:])
	}

	findingCache, astCache, summaryCache := openCache(cfg, ruleSetHash)

	var scanners []scanner.Scanner
	var sca *scascan.SCAScanner
	sastScanner := sast.NewWithOptions(allRules, cfg.RootPath, findingCache, astCache, cfg.EnableGraphs, cfg.WorkerCount, sast.Options{Precision: cfg.Precision, CrossFile: crossFile, Summaries: summaryCache})
	scanners = append(scanners, sastScanner)
	if cfg.EnableSecrets {
		scanners = append(scanners, toolRoleSecrets{inner: secrets.New(), root: cfg.RootPath, legacy: cfg.Precision == "legacy"})
	}
	if cfg.EnableSCA {
		onError := cfg.SCAOnError
		if onError == "" {
			onError = "warn"
		}
		sca = scascan.New(onError)
		scanners = append(scanners, sca)
	}
	if cfg.EnableFrameworkChecks {
		scanners = append(scanners, framework.New(cfg.RootPath))
	}
	if cfg.IOCFeed != "" && !cfg.EnableIOC {
		return nil, fmt.Errorf("pipeline: an IOC feed was given but the IOC scanner is not enabled")
	}
	if cfg.EnableIOC {
		iocScanner, err := iocscan.New(iocscan.Options{Root: cfg.RootPath, FeedPath: cfg.IOCFeed})
		if err != nil {
			return nil, err
		}
		scanners = append(scanners, iocScanner)
	}

	// Load allowlist: explicit path, or auto-discover .zs-allow.yaml at root.
	var al *findings.AllowList
	allowPath := cfg.AllowFile
	if allowPath == "" {
		allowPath = filepath.Join(cfg.RootPath, ".zs-allow.yaml")
	}
	if _, statErr := os.Stat(allowPath); statErr == nil {
		al, err = findings.LoadAllowList(allowPath)
		if err != nil {
			return nil, fmt.Errorf("pipeline: load allowlist: %w", err)
		}
	}

	return &ScanPipeline{
		config:    cfg,
		walker:    walker.NewWalker(&walker.Options{ExcludeDirs: cfg.ExcludeDirs}),
		scanners:  scanners,
		collector: findings.NewCollector(),
		dedup:     findings.NewDeduplicator(),
		allowList: al,
		sca:       sca,
		sast:      sastScanner,
	}, nil
}

// loadAllRules loads rules from all known language dirs (embedded or custom).
func loadAllRules(cfg ScanConfig) ([]*rules.Rule, error) {
	loader := rules.NewLoader(rulesFS(cfg))
	var all []*rules.Rule
	for _, dir := range ruleDirsFor(cfg) {
		rs, err := loader.LoadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("load rules from %s: %w", dir, err)
		}
		all = append(all, rs...)
	}
	if cfg.ExtraRulesDir == "" {
		return dropDisabled(all, cfg.DisabledRules), nil
	}

	seen := make(map[string]bool, len(all))
	for _, r := range all {
		seen[r.ID] = true
	}
	extra, err := rules.NewLoaderWithOptions(os.DirFS(cfg.ExtraRulesDir), rules.LoaderOptions{AllowUnknownFields: true, Warnf: func(f string, a ...any) { fmt.Fprintf(os.Stderr, "warning: "+f+"\n", a...) }}).LoadDir(".")
	if err != nil {
		return nil, fmt.Errorf("extra rules %s: %w", cfg.ExtraRulesDir, err)
	}
	for _, r := range extra {
		if seen[r.ID] {
			return nil, fmt.Errorf("extra rules %s: rule ID %s duplicates an existing rule", cfg.ExtraRulesDir, r.ID)
		}
		seen[r.ID] = true
	}
	return dropDisabled(append(all, extra...), cfg.DisabledRules), nil
}

// dropDisabled removes rules whose ID is in disabled (ScanConfig.DisabledRules).
func dropDisabled(all []*rules.Rule, disabled []string) []*rules.Rule {
	if len(disabled) == 0 {
		return all
	}
	skip := make(map[string]bool, len(disabled))
	for _, id := range disabled {
		skip[id] = true
	}
	kept := make([]*rules.Rule, 0, len(all))
	for _, r := range all {
		if !skip[r.ID] {
			kept = append(kept, r)
		}
	}
	return kept
}

// rulesFS returns the fs.FS to load rules from.
func rulesFS(cfg ScanConfig) fs.FS {
	if cfg.RulesDir != "" {
		return os.DirFS(cfg.RulesDir)
	}
	return rules.EmbeddedFS
}

// ruleDirsFor returns the directories HashRuleSet/loadAllRules should read,
// matching whichever rule source (embedded or external --rules) is active.
func ruleDirsFor(cfg ScanConfig) []string {
	if cfg.RulesDir != "" {
		return []string{"."}
	}
	return rules.RuleDirs
}

// openCache opens the on-disk cache under <cfg.RootPath>/.zerostrike/cache,
// or returns Noop implementations if caching is disabled (--no-cache) or if
// opening the real cache fails for any reason (e.g. a read-only or
// unwritable RootPath). A cache-open failure must never fail pipeline
// construction - caching is strictly a performance optimization, matching
// the same principle already applied to cache reads/writes inside the SAST
// scanner (see internal/scanner/sast/sast.go): a scan must always be able
// to proceed without a working cache, just slower.
func openCache(cfg ScanConfig, ruleSetHash string) (cache.FindingCache, cache.ASTCache, cache.SummaryCache) {
	if cfg.NoCache {
		return cache.NoopCache{}, cache.NoopASTCache{}, cache.NoopSummaryCache{}
	}

	cacheRoot := filepath.Join(cfg.RootPath, ".zerostrike", "cache")
	mgr, err := cache.Open(cacheRoot, cache.Meta{
		FormatVersion:   cache.FormatVersion,
		EngineVersion:   version.CacheKey(),
		RuleSetHash:     ruleSetHash,
		IRSchemaVersion: ir.SchemaVersion,
		SummarySchemaVersion: xfile.SchemaVersion,
	})
	if err != nil {
		return cache.NoopCache{}, cache.NoopASTCache{}, cache.NoopSummaryCache{}
	}
	return mgr.Findings, mgr.AST, mgr.Summaries
}

// excludeNonSecurityTiers drops findings outside the security tier, counting
// each one in result.TierExcluded and result.TierExcludedByRule. Done after
// dedup so a finding reported by two engines is counted once.
func excludeNonSecurityTiers(all []core.Finding, result *ScanResult) []core.Finding {
	kept := all[:0]
	for _, f := range all {
		if f.Tier.IsDefault() {
			kept = append(kept, f)
			continue
		}
		result.TierExcluded++
		if result.TierExcludedByRule == nil {
			result.TierExcludedByRule = map[string]int{}
		}
		result.TierExcludedByRule[f.RuleID]++
	}
	return kept
}

// Run executes the scan and returns results.
func (p *ScanPipeline) Run(ctx context.Context) (*ScanResult, error) {
	fileCh, errCh := p.walker.Walk(p.config.RootPath)

	var allFiles []walker.FileEntry
	for entry := range fileCh {
		allFiles = append(allFiles, entry)
	}
	if err := <-errCh; err != nil {
		return nil, fmt.Errorf("walk failed: %w", err)
	}

	var result ScanResult

	// Drop test/fixture material before any scanner sees it.
	//
	// Filtered here, once, rather than inside the two per-scanner Accepts
	// loops below: those loops are duplicated between the serial and
	// concurrent branches, and a role check written twice is a role check
	// that eventually disagrees with itself. Filtering the shared input also
	// keeps FilesScanned honest and skips parsing the file at all.
	if !p.config.IncludeTests {
		kept := allFiles[:0]
		for _, f := range allFiles {
			if f.Role == walker.RoleTest {
				result.FilesSkipped++
				continue
			}
			kept = append(kept, f)
		}
		allFiles = kept
	}

	result.FilesScanned = len(allFiles)

	workers := p.config.WorkerCount
	if workers == 0 {
		workers = runtime.NumCPU()
	}

	if workers == 1 || len(p.scanners) <= 1 {
		for _, sc := range p.scanners {
			var accepted []walker.FileEntry
			for _, f := range allFiles {
				if sc.Accepts(f) {
					accepted = append(accepted, f)
				}
			}
			scanFindings, diags, err := sc.Scan(ctx, accepted)
			if err != nil {
				return nil, fmt.Errorf("scanner %s: %w", sc.Name(), err)
			}
			p.collector.Add(scanFindings)
			for _, d := range diags {
				loc := ""
				if d.Location != nil {
					loc = d.Location.File
				}
				result.Diagnostics = append(result.Diagnostics, scanDiagnostic{File: loc, Message: d.Message})
			}
		}
	} else {
		// ponytail: run all scanners concurrently; one goroutine per registered scanner
		type scannerResult struct {
			name     string
			findings []core.Finding
			diags    []scanDiagnostic
			err      error
		}
		ch := make(chan scannerResult, len(p.scanners))
		for _, sc := range p.scanners {
			sc := sc
			go func() {
				var accepted []walker.FileEntry
				for _, f := range allFiles {
					if sc.Accepts(f) {
						accepted = append(accepted, f)
					}
				}
				scanFindings, diags, err := sc.Scan(ctx, accepted)
				sr := scannerResult{name: sc.Name(), findings: scanFindings, err: err}
				if err == nil {
					for _, d := range diags {
						loc := ""
						if d.Location != nil {
							loc = d.Location.File
						}
						sr.diags = append(sr.diags, scanDiagnostic{File: loc, Message: d.Message})
					}
				}
				ch <- sr
			}()
		}
		for range len(p.scanners) {
			sr := <-ch
			if sr.err != nil {
				return nil, fmt.Errorf("scanner %s: %w", sr.name, sr.err)
			}
			p.collector.Add(sr.findings)
			result.Diagnostics = append(result.Diagnostics, sr.diags...)
		}
	}

	collected := p.collector.All()
	findings.SortStable(collected)
	sort.SliceStable(result.Diagnostics, func(i, j int) bool {
		a, b := result.Diagnostics[i], result.Diagnostics[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Message < b.Message
	})
	all := p.dedup.Deduplicate(collected)

	if !p.config.IncludeHardening {
		all = excludeNonSecurityTiers(all, &result)
	}

	if p.allowList != nil {
		kept := all[:0]
		for _, f := range all {
			if p.allowList.Suppressed(f) {
				result.Suppressed++
			} else {
				kept = append(kept, f)
			}
		}
		all = kept
	}

	findings.Correlate(all)

	result.Findings = all
	if p.sca != nil {
		result.Dependencies = p.sca.Inventory()
	}
	result.Frameworks = p.sast.Frameworks()
	return &result, nil
}

// toolRoleSecrets wraps the secrets scanner so a name-only (generic) secret in
// a CLI tool or dev script is demoted to the quality tier with role "tool".
// Provider-format keys (AWS, GitHub, PEM, ...) are never demoted: a real key
// in a script is still a leak. Nothing is dropped.
type toolRoleSecrets struct {
	inner  *secrets.SecretsScanner
	root   string
	legacy bool
}

func (t toolRoleSecrets) Name() string                     { return t.inner.Name() }
func (t toolRoleSecrets) Accepts(e walker.FileEntry) bool { return t.inner.Accepts(e) }

func (t toolRoleSecrets) Scan(ctx context.Context, files []walker.FileEntry) ([]core.Finding, []analyzer.Diagnostic, error) {
	out, diags, err := t.inner.Scan(ctx, files)
	if t.legacy || len(out) == 0 {
		return out, diags, err
	}
	det := detector.NewDetector()
	verdict := map[string]bool{}
	for i := range out {
		f := &out[i]
		if !f.Tier.IsDefault() || !secrets.IsGenericRule(f.RuleID) {
			continue
		}
		path := f.Location.File
		tool, seen := verdict[path]
		if !seen {
			if data, rerr := os.ReadFile(path); rerr == nil {
				rel := path
				if r, rerr := filepath.Rel(t.root, path); rerr == nil {
					rel = r
				}
				tool = walker.ContentLooksLikeTool(det.Detect(path, data), data, nil, walker.HasToolDirSegment(rel))
			}
			verdict[path] = tool
		}
		if tool {
			f.Tier = core.TierQuality
			if f.Metadata == nil {
				f.Metadata = map[string]string{}
			}
			f.Metadata["role"] = "tool"
		}
	}
	return out, diags, err
}
