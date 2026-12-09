// Package taint performs a lightweight, file-scoped taint pass over Python,
// JavaScript, TypeScript, and C# IR. It exists to reduce false positives on
// injection rules that previously fired on any call to a sink function,
// regardless of whether the argument actually came from untrusted input.
//
// The pass is text-based and flow-insensitive within a file: it walks
// assignments in source order and keeps one final tainted-variable set per
// file. It understands per-language source and sanitizer patterns (see
// patterns.go) and same-file function calls via per-function summaries
// (see summary.go).
package taint

import (
	"regexp"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/graph"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// Result is the output of BuildContext: which variables are tainted, and a
// human-readable reason for each — the RHS text/expression that most
// recently caused the taint verdict.
type Result struct {
	Tainted map[string]bool
	Reasons map[string]string // keyed by variable name, only set when Tainted[name] is true
	// Paths holds the source-to-sink location chain for each tainted
	// variable, only populated when BuildContext is given a non-nil *graph.DFG
	// (i.e. --enable-graphs). A variable can be Tainted with no entry in
	// Paths if the DFG couldn't confirm its definition reaches this point
	// (see extendPath) — the flow-insensitive verdict is still trusted, the
	// precise path just isn't.
	Paths map[string][]core.Location

	// Weak marks tainted variables whose taint comes only from the
	// function-parameter seeding below, with no matched source pattern
	// anywhere upstream. It is a subset of Tainted.
	//
	// The distinction exists because parameter seeding is deliberately
	// imprecise: every parameter of every function is treated as untrusted so
	// that a handler-extracts/helper-executes split still reports (see the
	// seeding comment in BuildContext). That is right for a SQL sink, but on
	// its own it makes `setTimeout(cb, delay)`, `fetch(url)` and
	// `new RegExp(pattern)` fire on any ordinary helper that happens to take
	// an argument — which is where three of the six false-positive classes in
	// the triage of a real scan came from.
	//
	// Rules that are noisy under that assumption opt out with the
	// require_real_source filter, which demands a variable that is tainted and
	// NOT weak. Rules where parameter taint is the point (SQL, command
	// injection, path traversal) ignore Weak entirely and keep their recall.
	Weak map[string]bool

	// PathSafe marks tainted variables whose value went through a path-class
	// sanitizer (path.basename, a random-name generator; see
	// languagePatterns.PathSanitizers), directly or by propagation from other
	// path-safe variables. It is a subset of Tainted: such a variable is still
	// tainted for every other sink, and only rules carrying the
	// honor_path_sanitizers filter treat it as clean.
	PathSafe map[string]bool

	// SQLSafe maps tainted variables neutralized for SQL sinks to SQLSafeQuoted
	// or SQLSafeAny (see sqlsafe.go). Only rules with honor_sql_sanitizers read
	// it, and only SQLSafeAny clears a variable: a quote-only escape protects the
	// value where it is used inside quotes, which is decided when the variable is
	// folded into a larger string.
	SQLSafe map[string]int8

	// ParamsOnly marks tainted variables whose only source is a
	// string-valued one (Express req.params), directly or by propagation. A
	// route parameter cannot carry a NoSQL operator object, so operator
	// injection rules opt out of it with the exclude_params_source filter;
	// every other rule still sees the variable as tainted.
	ParamsOnly map[string]bool

	// FrameworkSources are the request-accessor patterns added for the
	// file's high-confidence frameworks (empty when none). The engine reuses
	// them to recognize an inline source (sink(Request.Query["q"])).
	FrameworkSources []*regexp.Regexp

	// Residual maps a variable that is NOT tainted because a sanitizer
	// neutralized it, to the sink kinds that sanitizer covers. For any other
	// kind of sink the value is still attacker-influenced: html.escape output
	// must not reach os.system as "clean". Empty in legacy mode.
	Residual map[string]Residual

	// ConstTables is reserved for constant-table tracking (filled by a later
	// work package); empty here.
	ConstTables map[string]bool

	// XFile marks tainted variables whose taint came through a cross-file view
	// fact (an incoming-parameter seed or a resolved call's summary). Empty
	// unless Options.XFile was set.
	XFile map[string]bool

	// Flow is the position-indexed overlay (see flow.go). Nil in legacy mode and
	// for languages other than Python, JS, TS and Java.
	Flow *FlowMap

	// CleanMembers maps the name of a validated DTO parameter (Java @Valid) to
	// the members whose value its bean-validation constraints proved clean: a
	// field name for a field read, "()" plus the accessor for a getter call
	// (see CleanMemberRead). The parameter itself stays tainted for every other
	// use. Empty in legacy mode.
	CleanMembers map[string]map[string]bool
}

// Build walks file in source order and returns the set of variable names
// whose value may originate from an untrusted source. It is a thin wrapper
// over BuildContext for callers that don't need the taint reasons.
//
// Every assignment overwrites its LHS entry with a fresh verdict:
//
//   - RHS matches a sanitizer call     → false (clears prior taint)
//   - RHS matches a source pattern     → true
//   - RHS references a tainted name    → true
//   - RHS calls a same-file function whose summary is alwaysTainted, or is
//     a pass-through called with a tainted argument → true
//   - none of the above                → false (this overwrite is the fix
//     for the historical never-clears bug: x = "literal" now un-taints x)
//
// Augmented assignments (x += y) additionally keep the LHS's previous
// verdict, since the prior value flows into the result.
//
// ponytail: taint is tracked per file, not per function scope, and the map
// is flow-insensitive (one final verdict per name for the whole file).
// Consequences: (1) two functions reusing a variable name can still
// interact — the *last* assignment in source order wins, so a later clean
// reassignment in one function clears taint that another function's sink
// already saw (possible false negative), and a later tainted assignment
// still cross-contaminates an earlier clean use (possible false positive);
// (2) same-file pass-through/always-tainted function calls ARE now tracked
// via summaries, and reassignment-to-clean now clears taint. Cross-file
// taint and true flow-sensitivity need the CFG/DFG graph layer (deferred —
// see docs/roadmap/SPRINT-22-GRAPH-LAYER-CFG-DFG.md).
func Build(file *ir.IRFile, symbols symboltable.SymbolTable) map[string]bool {
	return BuildContext(file, symbols, nil).Tainted
}

// BuildContext performs the same walk as Build but additionally tracks, per
// tainted variable, the reason it's tainted — the RHS text of a matched
// source pattern, "propagated from <name>" for a tainted-identifier
// reference, or "tainted via <callee>(...)" for a same-file summarized call.
// See Build's doc comment for the full verdict rules.
func BuildContext(file *ir.IRFile, symbols symboltable.SymbolTable, dfg *graph.DFG) Result {
	return BuildContextWithOptions(file, symbols, dfg, Options{})
}

// BuildContextWithOptions is BuildContext plus Options. With o.Legacy the old
// anchor-free sanitizer check is kept and no Residual is produced.
func BuildContextWithOptions(file *ir.IRFile, symbols symboltable.SymbolTable, dfg *graph.DFG, o Options) Result {
	residual := make(map[string]Residual)
	constTables := make(map[string]bool)
	tainted := make(map[string]bool)
	reasons := make(map[string]string)
	paths := make(map[string][]core.Location)
	weak := make(map[string]bool)
	pathSafe := make(map[string]bool)
	sqlSafe := make(map[string]int8)
	paramsOnly := make(map[string]bool)
	if file == nil || file.Root == nil {
		return Result{Tainted: tainted, Reasons: reasons, Paths: paths, Weak: weak, PathSafe: pathSafe, SQLSafe: sqlSafe, ParamsOnly: paramsOnly, Residual: residual, ConstTables: constTables}
	}
	pats := patternsFor(file.Language)
	fw := frameworkSeeding(file)
	if fw != nil {
		pats.Sources = append(append([]*regexp.Regexp(nil), pats.Sources...), fw.sources...)
	}
	medium := mediumSources(file)
	if len(medium) > 0 {
		pats.Sources = append(append([]*regexp.Regexp(nil), pats.Sources...), medium...)
	}
	summaries, defCount := buildSummaries(file, pats)
	var consts *constInfo
	if !o.Legacy {
		for k := range moduleConstTables(file) {
			constTables[k] = true
		}
		consts = &constInfo{defCount: defCount, tables: constTables}
	}

	// Seed function parameters as tainted before walking assignments.
	//
	// Without this the engine only ever sees taint that both originates and
	// is consumed inside one function body, which is not how real code is
	// written: the request handler extracts the value and a helper does the
	// dangerous thing with it. dvpwa is the clean demonstration — 0 findings
	// across 40 files of a deliberately vulnerable SQL-injection app, because
	// every DAO takes its input as a parameter:
	//
	//     q = ("INSERT INTO students (name) VALUES ('%(name)s')" % {'name': name})
	//     await cur.execute(q)      # `name` is a bare parameter
	//
	// Seeding happens up front rather than per-scope because the taint map is
	// file-scoped and flow-insensitive (see Build's doc comment); a later
	// clean reassignment still clears the verdict, since the assignment walk
	// below runs afterwards and overwrites.
	//
	// ponytail: every parameter is seeded, not just those of request-handler
	// -shaped functions. Type-aware or entry-point-only seeding would be more
	// precise; this is the version whose cost is measurable against the
	// corpus's --max-fp 0 gate. Narrow it if that gate or the real-target
	// false-positive rate says to.
	xe := newXEnv(o, pats)
	var xHandled map[*ir.IRNode]bool // functions whose seeds come from the view
	var xJoined map[string]xfile.Fact
	var xOrder []string
	var xvars map[string]bool
	if xe != nil {
		xvars = xe.vars
		xJoined, xOrder, xHandled = xe.collectSeeds(file)
	}
	if fw == nil {
		ir.Walk(file.Root, func(n *ir.IRNode) bool {
			if n.Kind != ir.NodeKindFunction || xHandled[n] {
				return true
			}
			params, _ := n.Attrs["parameters"].([]string)
			for _, p := range params {
				if p == "" || p == "_" {
					continue
				}
				tainted[p] = true
				reasons[p] = "unvalidated function parameter " + p
				// Seeded taint with no source pattern behind it — see Result.Weak.
				weak[p] = true
			}
			return true
		})
	} else {
		// A framework with file-level evidence tells us which parameters
		// the request actually reaches: seed those (real sources, so not
		// weak) and leave every other function's parameters clean. The
		// framework's own accessors joined the source patterns above.
		ir.Walk(file.Root, func(n *ir.IRNode) bool {
			if n.Kind != ir.NodeKindFunction && n.Kind != ir.NodeKindUnknown {
				return true
			}
			for _, e := range fw.entries {
				strong, weakParams := e.entries.ParamsSplit(n)
				for _, p := range strong {
					if p == "" || p == "_" {
						continue
					}
					tainted[p] = true
					reasons[p] = e.name + " request parameter " + p
					delete(weak, p)
				}
				for _, p := range weakParams {
					if p == "" || p == "_" || (tainted[p] && !weak[p]) {
						continue
					}
					tainted[p] = true
					reasons[p] = e.name + " entry-point parameter " + p
					weak[p] = true
				}
			}
			return true
		})
	}

	if xe != nil {
		xe.applySeeds(xJoined, xOrder, tainted, reasons, weak, residual)
	}

	// WP7b: bean-validation guards (see validation.go).
	var cleanMembers map[string]map[string]bool
	if !o.Legacy {
		tr := newTypeResolver(file, o.XFile)
		clearValidatedParams(file, tr, func(p string) {
			delete(tainted, p)
			delete(reasons, p)
			delete(weak, p)
			delete(xvars, p)
		})
		cleanMembers = buildCleanMembers(file, tr)
		consts.setValidation(cleanMembers, buildQuoteEscapes(file), schemaEntries(file))
	}

	// directSrc marks assignments whose taint is a matched source (no upstream
	// name involved), from the final walk; BuildFlow turns them into FlowTainted.
	directSrc := map[*ir.IRNode]bool{}
	walkAssignments := func() {
		directSrc = map[*ir.IRNode]bool{}
		ir.Walk(file.Root, func(n *ir.IRNode) bool {
			if n.Kind != ir.NodeKindAssignment {
				return true
			}
			lhs, _ := n.Attrs["lhs"].(string)
			if lhs == "" {
				return true
			}
			if skipNameMapWrite(n) {
				return true
			}
			xe.reset()
			verdict, reason, ref, res := assignmentVerdict(n, pats, summaries, consts, symbols, tainted, weak, residual, file.Language, o.Legacy, xe)
			if !verdict && classLevel(n) {
				// A class-body attribute is not a variable of any function: its
				// clean value must not clear a same-named parameter.
				return true
			}
			aug, _ := n.Attrs["augmented"].(bool)
			if verdict && ref == "" && !aug && !(xe != nil && xe.weakResult) {
				directSrc[n] = true
			}
			sc := sqlClass(n, pats, tainted, sqlSafe)
			for _, name := range taintTargetNames(lhs) {
				v, rs, rf := verdict, reason, ref
				wasTainted := tainted[name]
				if aug && !v && tainted[name] {
					// Inherits the previous verdict; keep the previously
					// recorded reason instead of overwriting with empty.
					v, rs, rf = true, reasons[name], name
				}
				tainted[name] = v
				if !v && res != nil {
					residual[name] = *res
				} else {
					delete(residual, name)
				}
				if v {
					// Weakness follows the same edge the verdict came from.
					// assignmentTaintsLHS returns a non-empty ref only when the
					// verdict was "RHS references an already-tainted name", so
					// ref != "" is exactly the propagation case and inherits that
					// name's tier. Everything else that yields true is a matched
					// source pattern or a function summary, both of which are
					// real sources, so the LHS becomes strong.
					if rf != "" {
						weak[name] = weak[rf]
					} else if xe != nil && xe.weakResult {
						weak[name] = true
					} else {
						delete(weak, name)
					}
					if xe != nil {
						if xe.crossed || (rf != "" && xe.vars[rf] && !weak[rf]) {
							xe.vars[name] = true
						} else {
							delete(xe.vars, name)
						}
					}
					reasons[name] = rs
					if pathSanitized(n, pats, tainted, pathSafe) {
						pathSafe[name] = true
					} else {
						delete(pathSafe, name)
					}
					// An augmented assignment keeps the old value, so it is SQL-safe only if that was.
					if sc != 0 && !(aug && wasTainted && sqlSafe[name] != SQLSafeAny) {
						sqlSafe[name] = sc
					} else {
						delete(sqlSafe, name)
					}
					if paramsOnlySource(n, pats, tainted, paramsOnly) {
						paramsOnly[name] = true
					} else {
						delete(paramsOnly, name)
					}
					if dfg != nil {
						if p := extendPath(n, rf, dfg, paths); p != nil {
							paths[name] = p
						} else {
							delete(paths, name)
						}
					}
				} else {
					delete(reasons, name)
					delete(paths, name)
					delete(weak, name)
					delete(pathSafe, name)
					delete(sqlSafe, name)
					delete(paramsOnly, name)
					if xe != nil {
						delete(xe.vars, name)
					}
				}
			}
			return true
		})
	}
	walkAssignments()

	if fw != nil {
		// Data reaches a helper through a call, not by the helper's name
		// being a parameter: a helper whose parameters are not request-bound
		// stays clean unless a same-file call passes it something tainted.
		// Parameters are matched by callee name, not position, which keeps
		// this independent of each grammar's argument layout; a few rounds
		// carry taint through helper-calls-helper chains.
		for round := 0; round < 3; round++ {
			if !seedCalledHelpers(file, pats, tainted, reasons, weak) {
				break
			}
			walkAssignments()
		}
	}
	res := Result{Tainted: tainted, Reasons: reasons, Paths: paths, Weak: weak, PathSafe: pathSafe, SQLSafe: sqlSafe, ParamsOnly: paramsOnly, Residual: residual, ConstTables: constTables, XFile: xvars, CleanMembers: cleanMembers}
	if !o.Legacy {
		res.Flow = BuildFlow(file, o.XFile, directSrc)
	}
	if fw != nil {
		res.FrameworkSources = fw.sources
	}
	if len(medium) > 0 {
		res.FrameworkSources = append(append([]*regexp.Regexp(nil), res.FrameworkSources...), medium...)
	}
	return res
}

// paramsOnlySource reports whether the assignment's taint comes only from a
// string-valued source: its RHS matches a ParamsSources pattern and no other
// source, or it references tainted identifiers that are all params-only.
func paramsOnlySource(n *ir.IRNode, pats languagePatterns, tainted, paramsOnly map[string]bool) bool {
	if len(pats.ParamsSources) == 0 {
		return false
	}
	rhs, _ := n.Attrs["rhs"].(string)
	if matchesAny(pats.ParamsSources, rhs) {
		// Any other source in the same expression keeps it fully tainted.
		rest := rhs
		for _, ps := range pats.ParamsSources {
			rest = ps.ReplaceAllString(rest, "")
		}
		return !matchesAny(pats.Sources, rest)
	}
	if matchesAny(pats.Sources, rhs) || len(n.Children) == 0 {
		return false
	}
	rhsNode := n.Children[len(n.Children)-1]
	seen := false
	for _, d := range append([]*ir.IRNode{rhsNode}, ir.Descendants(rhsNode)...) {
		if d.Kind == ir.NodeKindIdentifier && tainted[d.Text] {
			if !paramsOnly[d.Text] {
				return false
			}
			seen = true
		}
	}
	return seen
}

// pathSanitized reports whether the assignment's value is clean for file-path
// sinks: its RHS text runs a path-class sanitizer, or it has no source match
// and every tainted identifier it references is itself path-safe (so
// path.join(DIR, safeName) stays safe when safeName is).
func pathSanitized(n *ir.IRNode, pats languagePatterns, tainted, pathSafe map[string]bool) bool {
	if len(pats.PathSanitizers) == 0 {
		return false
	}
	rhs, _ := n.Attrs["rhs"].(string)
	if matchesAny(pats.PathSanitizers, rhs) {
		return true
	}
	if matchesAny(pats.Sources, rhs) || len(n.Children) == 0 {
		return false
	}
	rhsNode := n.Children[len(n.Children)-1]
	seen := false
	for _, d := range append([]*ir.IRNode{rhsNode}, ir.Descendants(rhsNode)...) {
		if d.Kind == ir.NodeKindIdentifier && tainted[d.Text] {
			if !pathSafe[d.Text] {
				return false
			}
			seen = true
		}
	}
	return seen
}

// lhsNames splits an assignment's LHS text into the individual variable names
// it binds.
//
// Builders store the whole `left` span as one Attrs["lhs"] string, so Go's
// `num, _ := strconv.Atoi(val)` and Python's `a, b = f()` both arrive here as
// the literal text "num, _" / "a, b". Keying taint on that verbatim loses the
// binding outright: a later reference to bare `num` never matches the key
// "num, _". Since `value, err := fn()` is Go's near-universal call idiom, that
// silently dropped taint across most real Go code — it is why ZS-GO-014
// (integer overflow) was authored, never fired, and was removed in Sprint 28
// instead of shipped, and why damn-vulnerable-golang's annotated CWE-190 case
// (`val := ...Query().Get("val"); num, _ := strconv.Atoi(val)`) went undetected.
//
// Only the taint map keys are split. Attrs["lhs"] is deliberately left intact
// so rules matching on lhs_identifier keep seeing the original source text.
func lhsNames(lhs string) []string {
	if !strings.Contains(lhs, ",") {
		return []string{lhs}
	}
	var out []string
	for _, p := range strings.Split(lhs, ",") {
		// "_" is Go's blank identifier — nothing can ever reference it back,
		// so a taint entry for it would only be dead weight in the map.
		if p = strings.TrimSpace(p); p != "" && p != "_" {
			out = append(out, p)
		}
	}
	return out
}

// taintTargetNames is lhsNames plus JS/TS destructuring: `{ a, b: c = 1, ...r }`
// and `[a, b]` bind a, c and r (and a, b), so `const { userName } = req.body`
// taints userName. Used only where taint is written to the name map.
func taintTargetNames(lhs string) []string {
	t := strings.TrimSpace(lhs)
	if len(t) < 2 || (t[0] != '{' && t[0] != '[') {
		return lhsNames(lhs)
	}
	var out []string
	var walk func(p string)
	walk = func(p string) {
		p = strings.TrimSpace(p)
		if len(p) >= 2 && (p[0] == '{' || p[0] == '[') && (p[len(p)-1] == '}' || p[len(p)-1] == ']') {
			depth, start := 0, 0
			in := p[1 : len(p)-1]
			for i := 0; i <= len(in); i++ {
				if i == len(in) || (in[i] == ',' && depth == 0) {
					walk(in[start:i])
					start = i + 1
					continue
				}
				switch in[i] {
				case '{', '[', '(':
					depth++
				case '}', ']', ')':
					depth--
				}
			}
			return
		}
		// key: value  ->  value ; name = default -> name ; ...rest -> rest
		d := 0
		for i := 0; i < len(p); i++ {
			switch p[i] {
			case '{', '[', '(':
				d++
			case '}', ']', ')':
				d--
			case ':':
				if d == 0 {
					walk(p[i+1:])
					return
				}
			case '=':
				if d == 0 {
					walk(p[:i])
					return
				}
			}
		}
		p = strings.TrimPrefix(p, "...")
		if p != "" && simpleIdent.MatchString(p) {
			out = append(out, p)
		}
	}
	walk(t)
	if len(out) == 0 {
		return lhsNames(lhs)
	}
	return out
}

// extendPath builds the source-to-sink location chain for a tainted
// assignment n whose taint verdict came from referencing variable ref (empty
// when n is itself a direct source match or an opaque same-file-call
// summary — see assignmentTaintsLHS). Returns nil when ref is non-empty but
// dfg can't confirm ref's definition reaches n (e.g. across a branch this
// sprint's CFG doesn't thread through — see graph.NewCFG's doc comment):
// the flow-insensitive taint verdict is still trusted, but the precise path
// isn't extended past what the graph can confirm.
func extendPath(n *ir.IRNode, ref string, dfg *graph.DFG, paths map[string][]core.Location) []core.Location {
	if ref == "" {
		return []core.Location{n.Location}
	}
	if len(dfg.ReachingDefs[n.NodeID][ref]) == 0 {
		return nil
	}
	prefix := paths[ref]
	path := make([]core.Location, len(prefix), len(prefix)+1)
	copy(path, prefix)
	return append(path, n.Location)
}

// assignmentTaintsLHS computes the fresh taint verdict for one assignment,
// a human-readable reason for a true verdict (empty for false), and the
// upstream tainted identifier name it propagated from, if any (empty for a
// direct source match, a summarized-call verdict, or a false verdict).
func assignmentTaintsLHS(n *ir.IRNode, pats languagePatterns, summaries map[string]functionSummary, symbols symboltable.SymbolTable, tainted map[string]bool) (bool, string, string) {
	v, r, ref, _ := assignmentVerdict(n, pats, summaries, nil, symbols, tainted, nil, nil, core.LangUnknown, true, nil)
	return v, r, ref
}

// assignmentVerdict is assignmentTaintsLHS plus the residual-taint result. In
// legacy mode it behaves exactly as before and returns a nil Residual.
//
// In non-legacy mode the sanitizer step works on the catalogue: sanitizer
// calls are blanked out of the RHS text (balanced parentheses), so a
// sanitizer around one operand no longer hides a tainted sibling operand
// (foo(shlex.quote(a), b) stays tainted through b). What is left decides:
// a source or tainted identifier means tainted; otherwise the value is clean,
// and if the sanitizer covers only some sink kinds a Residual records which.
func assignmentVerdict(n *ir.IRNode, pats languagePatterns, summaries map[string]functionSummary, consts *constInfo, symbols symboltable.SymbolTable, tainted, weak map[string]bool, residual map[string]Residual, lang core.Language, legacy bool, xe *xenv) (bool, string, string, *Residual) {
	rhs, _ := n.Attrs["rhs"].(string)
	// A language with no catalogue (hand-built or unknown IR) keeps the old check.
	legacy = legacy || len(byLang[lang]) == 0
	var xstrong bool
	if legacy {
		xe = nil
	}
	// WP6: a conditional of constants, a parenthesised or concatenated
	// constant, is one of a fixed set of values whatever its condition holds.
	// Only the composite forms are decided here; a plain value keeps the
	// verdict it always had.
	if !legacy && len(n.Children) > 0 && IsCompositeConstExpr(lang, n.Children[len(n.Children)-1], nil) {
		return false, "", "", nil
	}
	if legacy {
		if matchesAny(pats.Sanitizers, rhs) {
			return false, "", "", nil
		}
	} else if stripped, kinds, removed, ok := stripWithHelpers(n, rhs, consts.entries(byLang[lang]), xe, &xstrong); ok {
		if matchesAny(pats.Sources, stripped) {
			return true, rhs, "", nil
		}
		for _, tok := range identToken.FindAllString(stripped, -1) {
			if tainted[tok] {
				return true, "propagated from " + tok, tok, nil
			}
		}
		// Clean after stripping. Carry over residuals of identifiers that
		// remain in the expression.
		out := residualOf(stripped, residual, kinds)
		if kinds == AllKinds {
			return false, "", "", out
		}
		w := !xstrong
		if matchesAny(pats.Sources, removed) {
			w = false
		} else {
			for _, tok := range identToken.FindAllString(removed, -1) {
				if tainted[tok] && !weak[tok] {
					w = false
				}
			}
		}
		if out != nil {
			out.Weak = out.Weak && w
			out.Except &= kinds
			return false, "", "", out
		}
		return false, "", "", &Residual{Except: kinds, Weak: w}
	}
	if matchesAny(pats.Sources, rhs) {
		return true, rhs, "", nil
	}
	if consts != nil && constantValue(n, rhs, summaries, consts, symbols) {
		// Step 2.5: a call to a constant-returning helper, or a lookup into a
		// constant table, yields a constant whatever its arguments or key.
		return false, "", "", nil
	}
	if xe.constCall(n) {
		// A resolved call to a function whose summary is constant.
		return false, "", "", nil
	}
	if r := consts.quoteEscaped(n, tainted, weak); r != nil {
		// WP7b: a SQL string built only from quote-escaped values between quotes.
		return false, "", "", r
	}
	if ref, ok := rhsReferencesTainted(n, tainted, consts.cleanMembers()); ok {
		return true, "propagated from " + ref, ref, nil
	}
	if xe != nil {
		if callee, ok := xe.callVerdict(n, tainted, weak, residual); ok {
			return true, "tainted via " + callee + "(...) (cross-file)", "", nil
		}
	}
	if callee, ok := callTaintedViaSummary(n, summaries, symbols, tainted); ok {
		return true, "tainted via " + callee + "(...)", "", nil
	}
	if legacy {
		return false, "", "", nil
	}
	return false, "", "", residualOf(rhs, residual, AllKinds)
}

// residualOf intersects the Except sets of the residual identifiers that
// appear in text, seeded with start. It returns nil when none appear.
func residualOf(text string, residual map[string]Residual, start SinkKindSet) *Residual {
	if len(residual) == 0 {
		return nil
	}
	var out *Residual
	for _, tok := range identToken.FindAllString(text, -1) {
		r, ok := residual[tok]
		if !ok {
			continue
		}
		if out == nil {
			out = &Residual{Except: r.Except & start, Weak: r.Weak}
			continue
		}
		out.Except &= r.Except
		out.Weak = out.Weak && r.Weak
	}
	return out
}

// rhsReferencesTainted reports whether the assignment's right-hand-side
// subtree contains an identifier already known to be tainted, and if so,
// that identifier's name.
func rhsReferencesTainted(assignment *ir.IRNode, tainted map[string]bool, clean map[string]map[string]bool) (string, bool) {
	if len(assignment.Children) == 0 {
		return "", false
	}
	rhsNode := assignment.Children[len(assignment.Children)-1]
	if rhsNode.Kind == ir.NodeKindIdentifier && tainted[rhsNode.Text] {
		return rhsNode.Text, true
	}
	for _, d := range ir.Descendants(rhsNode) {
		if d.Kind == ir.NodeKindIdentifier && tainted[d.Text] && !CleanMemberRead(d, clean) {
			return d.Text, true
		}
	}
	return "", false
}

// callTaintedViaSummary reports whether the assignment's RHS is a call to a
// same-file function whose summary marks the result tainted: alwaysTainted
// unconditionally, or passesThroughParam when at least one call argument is
// itself tainted. The callee must resolve to a locally defined function via
// the symbol table — imported or stdlib names are ignored. When true, also
// returns the callee's name.
func callTaintedViaSummary(assignment *ir.IRNode, summaries map[string]functionSummary, symbols symboltable.SymbolTable, tainted map[string]bool) (string, bool) {
	if len(summaries) == 0 || symbols == nil || len(assignment.Children) == 0 {
		return "", false
	}
	call := assignment.Children[len(assignment.Children)-1]
	if call.Kind != ir.NodeKindCall {
		return "", false
	}
	name := simpleCalleeName(call)
	if name == "" {
		return "", false
	}
	sum, ok := summaries[name]
	if !ok {
		return "", false
	}
	scope := symbols.ScopeAt(assignment.Location)
	sym, found := symbols.Resolve(name, scope.ID)
	if !found || sym.Kind != symboltable.SymbolFunction {
		return "", false
	}
	if sum.alwaysTainted {
		return name, true
	}
	if sum.passesThroughParam && anyCallArgTainted(call, tainted) {
		return name, true
	}
	return "", false
}

// simpleCalleeName extracts a plain-identifier callee (helper(...)); calls
// through attributes (obj.method(...)) are not same-file functions and
// return "".
func simpleCalleeName(call *ir.IRNode) string {
	for _, c := range call.Children {
		switch c.Kind {
		case ir.NodeKindIdentifier:
			return c.Text
		case ir.NodeKindAttribute:
			return ""
		}
	}
	return ""
}

// anyCallArgTainted reports whether any identifier in the call's argument
// subtrees (everything after the callee child) is tainted.
func anyCallArgTainted(call *ir.IRNode, tainted map[string]bool) bool {
	if len(call.Children) < 2 {
		return false
	}
	for _, argRoot := range call.Children[1:] {
		if argRoot.Kind == ir.NodeKindIdentifier && tainted[argRoot.Text] {
			return true
		}
		for _, d := range ir.Descendants(argRoot) {
			if d.Kind == ir.NodeKindIdentifier && tainted[d.Text] {
				return true
			}
		}
	}
	return false
}
