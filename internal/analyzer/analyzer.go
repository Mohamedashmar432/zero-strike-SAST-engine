package analyzer

import (
	"context"
	"regexp"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/graph"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// New returns the default Analyzer implementation. enableGraphs opts into
// building the CFG/DFG graph layer (Python IR only, this sprint — see
// internal/graph) for path-sensitive taint reporting; leave it false for the
// pre-existing flow-insensitive-only behavior at zero extra cost.
func New(enableGraphs bool) Analyzer { return NewWithOptions(Options{EnableGraphs: enableGraphs}) }

// Options configures the default Analyzer.
type Options struct {
	EnableGraphs bool
	// Legacy restores pre-precision-phase-1 analysis (anchor-free sanitizer
	// check, no per-sink-kind residual taint).
	Legacy bool
	// XFile is the file's cross-file view (Phase 2); nil leaves analysis
	// exactly as it was. Ignored when Legacy is set.
	XFile xfile.FileView
}

// NewWithOptions returns the default Analyzer configured with opts.
func NewWithOptions(opts Options) Analyzer {
	return &defaultAnalyzer{enableGraphs: opts.EnableGraphs, legacy: opts.Legacy, view: opts.XFile}
}

type defaultAnalyzer struct {
	enableGraphs bool
	legacy       bool
	view         xfile.FileView
}

func (a *defaultAnalyzer) Analyze(_ context.Context, file *ir.IRFile) (*AnalysisResult, error) {
	if file == nil {
		return &AnalysisResult{}, nil
	}
	symbols := symboltable.NewBuilder().Build(file)

	var cfg *graph.CFG
	var dfg *graph.DFG
	if a.enableGraphs && file.Language == core.LangPython && file.Root != nil {
		cfg = graph.NewCFG(file.Root)
		dfg = graph.NewDFG(file.Root, cfg)
	}

	tc := taint.BuildContextWithOptions(file, symbols, dfg, taint.Options{Legacy: a.legacy, XFile: a.view})
	return &AnalysisResult{
		File:          file.Path,
		IR:            file,
		Symbols:       symbols,
		CFG:           cfg,
		DFG:           dfg,
		TaintedVars:   tc.Tainted,
		WeakTaintVars: tc.Weak,
		PathSafeVars:  tc.PathSafe,
		SQLSafeVars:   tc.SQLSafe,
		ParamsOnlyVars: tc.ParamsOnly,
		TaintReasons:  tc.Reasons,
		FrameworkSources: tc.FrameworkSources,
		TaintPaths:    tc.Paths,
		ResidualTaint: tc.Residual,
		ConstTables:   tc.ConstTables,
		XFileVars:     tc.XFile,
		Flow:          tc.Flow,
		CleanMembers:  tc.CleanMembers,
		XFile:         a.xfileView(),
	}, nil
}

// xfileView is the view the engine consumes: nil in legacy mode.
func (a *defaultAnalyzer) xfileView() xfile.FileView {
	if a.legacy {
		return nil
	}
	return a.view
}

// Diagnostic is a non-finding observation from the analysis pass
// (e.g., parse errors, skipped generated files, unsupported syntax).
type Diagnostic struct {
	Severity string // "error" | "warning" | "info"
	Message  string
	Location *core.Location
}

// TaintFlow tracks data from a taint source to a taint sink.
// Sprint 8 will populate this from real DFG analysis.
type TaintFlow struct {
	Source core.Location
	Sink   core.Location
	Path   []core.Location
}

// AnalysisResult holds all analysis data for a single source file.
type AnalysisResult struct {
	File       string
	IR         *ir.IRFile
	Symbols    symboltable.SymbolTable
	CFG        *graph.CFG       // nil unless --enable-graphs flag is set
	DFG        *graph.DFG       // nil unless --enable-graphs flag is set
	CallGraph  *graph.CallGraph // nil unless --enable-graphs flag is set
	TaintFlows []TaintFlow      // nil in Sprint 1
	// TaintedVars holds variable names whose value may originate from an
	// untrusted source (see internal/analyzer/taint). File-scoped, with
	// per-language source/sanitizer patterns (Python/JS/TS/C#) and same-file
	// function summaries — see package taint's doc comment for the ceiling.
	TaintedVars map[string]bool
	// TaintReasons holds a human-readable reason for each tainted variable in
	// TaintedVars — the source expression, propagation origin, or summarized
	// call that most recently caused its taint verdict (see
	// internal/analyzer/taint.BuildContext). Keyed by the same variable
	// names as TaintedVars; only set for variables where TaintedVars is true.
	TaintReasons map[string]string
	// WeakTaintVars is the subset of TaintedVars whose taint comes only from
	// function-parameter seeding, with no source pattern upstream (see
	// internal/analyzer/taint.Result.Weak). Rules opt out of it with the
	// require_real_source filter.
	WeakTaintVars map[string]bool
	// PathSafeVars is the subset of TaintedVars cleaned for file-path sinks
	// only (see internal/analyzer/taint.Result.PathSafe). Rules opt in with
	// the honor_path_sanitizers filter.
	PathSafeVars map[string]bool
	// SQLSafeVars maps tainted variables neutralized for SQL sinks (see
	// internal/analyzer/taint.Result.SQLSafe). Rules opt in with honor_sql_sanitizers.
	SQLSafeVars map[string]int8
	// ParamsOnlyVars is the subset of TaintedVars whose only source is a
	// string-valued one such as req.params (see
	// internal/analyzer/taint.Result.ParamsOnly). Rules opt out of it with the
	// exclude_params_source filter.
	ParamsOnlyVars map[string]bool
	// TaintPaths holds the source-to-sink location chain for each tainted
	// variable (see internal/analyzer/taint.Result.Paths). Nil unless
	// --enable-graphs was set and the file's language has graph support
	// (Python only, this sprint).
	TaintPaths map[string][]core.Location
	// ResidualTaint maps variables that are untainted only because a
	// sanitizer neutralized them for specific sink kinds (see
	// internal/analyzer/taint.Result.Residual). Empty in legacy mode.
	ResidualTaint map[string]taint.Residual
	// CleanMembers is taint.Result.CleanMembers: members of validated DTO
	// parameters whose value bean validation proved clean.
	CleanMembers map[string]map[string]bool
	// ConstTables names module-level constant tables (filled by a later work
	// package; empty here).
	ConstTables map[string]bool
	// XFileVars is the subset of TaintedVars whose taint came through a
	// cross-file view fact (see internal/analyzer/taint.Result.XFile).
	XFileVars map[string]bool
	// Flow is the WP5 position-indexed taint overlay (nil in legacy mode).
	Flow *taint.FlowMap
	// XFile is the cross-file view the file was analysed with; nil when
	// cross-file analysis is off. The engine reads call summaries from it.
	XFile xfile.FileView
	// FrameworkSources are the request-accessor patterns the taint pass added
	// for the file's high-confidence frameworks (see
	// internal/analyzer/taint.Result.FrameworkSources); nil when none.
	FrameworkSources []*regexp.Regexp
	Diagnostics      []Diagnostic
}

// Analyzer runs analysis passes over an IRFile to produce an AnalysisResult.
type Analyzer interface {
	Analyze(ctx context.Context, file *ir.IRFile) (*AnalysisResult, error)
}
