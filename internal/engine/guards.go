package engine

import (
	"regexp"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
)

// Branch-edge guards (Phase 1, WP9).
//
// A sink argument is treated as clean when a recognised guard on the same
// variable provably holds on the path to the sink:
//
//  1. then-branch: the sink sits inside the consequence of an `if` whose whole
//     condition matches a guard's positive template;
//  2. early exit: an earlier, else-less `if` in an enclosing block whose
//     condition matches a guard's reject template and whose consequence ends
//     in return/raise/throw/abort(...).
//
// Everything is anchored on the whole condition text (read from the source
// bytes, because the IR drops operators and polarity), the variable must be
// the one named by the template, the nearest enclosing function bounds the
// search, and any assignment to the variable between the guard and the sink
// (or anywhere in a loop that encloses the sink but not the guard) voids it.
// Any doubt keeps the argument tainted. Without source bytes (embedded HTML
// scripts) or under --precision=legacy the whole file is skipped.
//
// Deferred forms (not implemented): else-branch guards, elif chains, guards
// through helper calls, try/except around int(), isinstance, length checks,
// aliases, taint-side guards protecting a later derived string, switch/case,
// loop continue, URL-host allow-lists and every Go, C# and PHP guard.

// guardState is the per-file memo for guards. A fileCtx is used by a single
// goroutine, so no locking is needed.
type guardState struct {
	lines    []int // byte offset of the start of each line
	linesOK  bool
	ifs      map[*ir.IRNode]*guardIf
	consts   map[string]int8
	reassign map[string]*regexp.Regexp
}

// guardIf is the parsed shape of an `if` node.
type guardIf struct {
	ok       bool
	cond     string
	condEnd  int        // source offset just past the condition
	ifEnd    int        // source offset just past the whole if statement
	body     *ir.IRNode // consequence (block or single statement)
	hasElse  bool
	terminal bool // body ends in return/raise/throw/abort(
}

// ---------------------------------------------------------------------------
// source positions

func (fc *fileCtx) offset(line, col int) (int, bool) {
	g := &fc.guard
	if !g.linesOK {
		g.linesOK = true
		g.lines = append(g.lines[:0], 0)
		for i, b := range fc.src {
			if b == '\n' {
				g.lines = append(g.lines, i+1)
			}
		}
	}
	if line < 1 || line > len(g.lines) || col < 0 {
		return 0, false
	}
	o := g.lines[line-1] + col
	if o > len(fc.src) {
		return 0, false
	}
	return o, true
}

func (fc *fileCtx) span(n *ir.IRNode) (int, int, bool) {
	s, ok1 := fc.offset(n.Location.StartLine, n.Location.StartCol)
	e, ok2 := fc.offset(n.Location.EndLine, n.Location.EndCol)
	if !ok1 || !ok2 || e < s {
		return 0, 0, false
	}
	return s, e, true
}

func gLeaf(n *ir.IRNode) bool { return n.Kind == ir.NodeKindUnknown && len(n.Children) == 0 }

func isCommentLeaf(n *ir.IRNode) bool {
	if !gLeaf(n) {
		return false
	}
	t := strings.TrimSpace(n.Text)
	return strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*")
}

// ---------------------------------------------------------------------------
// if-statement parsing

var terminalStmt = regexp.MustCompile(`^(?:(?:return|raise|throw)\b|abort\s*\()`)

func (fc *fileCtx) parseIf(n *ir.IRNode) *guardIf {
	g := &fc.guard
	if gi, ok := g.ifs[n]; ok {
		return gi
	}
	if g.ifs == nil {
		g.ifs = map[*ir.IRNode]*guardIf{}
	}
	gi := &guardIf{}
	g.ifs[n] = gi
	ch := n.Children
	if len(ch) < 3 || !gLeaf(ch[0]) || ch[0].Text != "if" {
		return gi
	}
	ks, ke, ok := fc.span(ch[0])
	if !ok || ke > len(fc.src) || string(fc.src[ks:ke]) != "if" {
		return gi
	}
	condNode := ch[1]
	if gLeaf(condNode) {
		return gi
	}
	cs, ce, ok := fc.span(condNode)
	if !ok {
		return gi
	}
	cond := strings.TrimSpace(string(fc.src[cs:ce]))
	if cond == "" || hasComment(cond) {
		return gi
	}
	i := 2
	if i < len(ch) && gLeaf(ch[i]) && ch[i].Text == ":" {
		i++
	}
	if i >= len(ch) {
		return gi
	}
	body := ch[i]
	if gLeaf(body) {
		return gi
	}
	for _, c := range ch[i+1:] {
		if !isCommentLeaf(c) {
			gi.hasElse = true
		}
	}
	_, ie, ok := fc.span(n)
	if !ok {
		return gi
	}
	gi.cond = stripOuterParens(cond)
	gi.condEnd = ce
	gi.ifEnd = ie
	gi.body = body
	gi.terminal = fc.endsInExit(body)
	gi.ok = true
	return gi
}

// endsInExit reports whether the statement (or the last statement of the
// block) starts with return/raise/throw/abort(.
func (fc *fileCtx) endsInExit(body *ir.IRNode) bool {
	last := body
	if body.Kind == ir.NodeKindBlock {
		last = nil
		for _, c := range body.Children {
			if gLeaf(c) {
				continue
			}
			last = c
		}
		if last == nil {
			return false
		}
	}
	if last.Kind == ir.NodeKindReturn {
		return true
	}
	s, _, ok := fc.span(last)
	if !ok || s >= len(fc.src) {
		return false
	}
	end := s + 40
	if end > len(fc.src) {
		end = len(fc.src)
	}
	return terminalStmt.Match(fc.src[s:end])
}

// hasComment reports a #, // or /* outside string literals.
func hasComment(s string) bool {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '#':
			return true
		case '/':
			if i+1 < len(s) && (s[i+1] == '/' || s[i+1] == '*') {
				return true
			}
		}
	}
	return false
}

// stripOuterParens removes balanced outer parentheses (up to three pairs).
func stripOuterParens(s string) string {
	for i := 0; i < 3; i++ {
		s = strings.TrimSpace(s)
		if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
			return s
		}
		depth := 0
		var quote byte
		closesAtEnd := true
		for j := 0; j < len(s); j++ {
			c := s[j]
			if quote != 0 {
				if c == '\\' {
					j++
				} else if c == quote {
					quote = 0
				}
				continue
			}
			switch c {
			case '\'', '"', '`':
				quote = c
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 && j != len(s)-1 {
					closesAtEnd = false
				}
			}
		}
		if !closesAtEnd || depth != 0 {
			return s
		}
		s = s[1 : len(s)-1]
	}
	return strings.TrimSpace(s)
}

// ---------------------------------------------------------------------------
// the guard catalogue

const identRE = `[A-Za-z_$][A-Za-z0-9_$]*`
const litRE = `(?:'[^'\\\n]*'|"[^"\\\n]*"|-?\d+)`
const litListRE = litRE + `(?:\s*,\s*` + litRE + `)*\s*,?`

// guardForm is one template. A positive form holds inside the `if`'s
// consequence; a reject form holds after an `if` that exits when it matches.
type guardForm struct {
	id           string
	re           *regexp.Regexp
	reject       bool
	redirectOnly bool
	check        func(fc *fileCtx, m map[string]string) bool
}

func pair(id string, posRE, rejRE string, redirectOnly bool, check func(fc *fileCtx, m map[string]string) bool) []guardForm {
	out := []guardForm{{id: id, re: regexp.MustCompile(`^` + posRE + `$`), redirectOnly: redirectOnly, check: check}}
	if rejRE != "" {
		out = append(out, guardForm{id: id, re: regexp.MustCompile(`^` + rejRE + `$`), reject: true, redirectOnly: redirectOnly, check: check})
	}
	return out
}

func groups(re *regexp.Regexp, s string) map[string]string {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	out := map[string]string{}
	for i, name := range re.SubexpNames() {
		if name != "" && i < len(m) {
			out[name] = m[i]
		}
	}
	return out
}

// safeClassBody accepts the body of a character class built only from
// a-z, A-Z, 0-9, \w, \d, _ and (as the last character) -.
func safeClassBody(body string) bool {
	body = strings.TrimSuffix(body, "-")
	if body == "" {
		return false
	}
	for body != "" {
		switch {
		case strings.HasPrefix(body, "a-z"), strings.HasPrefix(body, "A-Z"), strings.HasPrefix(body, "0-9"):
			body = body[3:]
		case strings.HasPrefix(body, `\w`), strings.HasPrefix(body, `\d`):
			body = body[2:]
		case body[0] == '_':
			body = body[1:]
		default:
			return false
		}
	}
	return true
}

// safeCharsPlus accepts `\w+`, `\d+` or `[SAFE]+` (nothing else).
func safeCharsPlus(p string) bool {
	if !strings.HasSuffix(p, "+") {
		return false
	}
	p = p[:len(p)-1]
	if p == `\w` || p == `\d` {
		return true
	}
	if len(p) > 2 && p[0] == '[' && p[len(p)-1] == ']' {
		return safeClassBody(p[1 : len(p)-1])
	}
	return false
}

// pyPatternSafe validates the Python pattern text of a fullmatch/match/search
// call. `$` alone is refused (it also matches before a trailing newline).
func pyPatternSafe(fn, pat string) bool {
	switch fn {
	case "fullmatch":
		pat = strings.TrimPrefix(pat, "^")
		pat = strings.TrimSuffix(pat, "$")
		return safeCharsPlus(pat)
	case "match", "search":
		if fn == "search" && !strings.HasPrefix(pat, "^") {
			return false
		}
		pat = strings.TrimPrefix(pat, "^")
		if !strings.HasSuffix(pat, `\Z`) {
			return false
		}
		return safeCharsPlus(strings.TrimSuffix(pat, `\Z`))
	}
	return false
}

func javaUnescape(s string) string { return strings.ReplaceAll(s, `\\`, `\`) }

// safeRedirectPrefix: a literal starting with "/" then a character other
// than "/" or "\" cannot leave the current origin.
func safeRedirectPrefix(lit string) bool {
	if len(lit) < 2 || len(lit) > 200 {
		return false
	}
	q := lit[0]
	if (q != '\'' && q != '"') || lit[len(lit)-1] != q {
		return false
	}
	p := lit[1 : len(lit)-1]
	return len(p) >= 2 && p[0] == '/' && p[1] != '/' && p[1] != '\\'
}

func memberCheck(fc *fileCtx, m map[string]string) bool {
	if c := m["c"]; c != "" {
		return fc.guardConstName(c)
	}
	return true // inline literal list, validated by the regexp
}

var (
	pyForms   []guardForm
	jsForms   []guardForm
	javaForms []guardForm
)

func init() {
	v := `(?P<v>` + identRE + `)`
	v2 := `(?P<v2>` + identRE + `)`
	sameV := func(_ *fileCtx, m map[string]string) bool { return m["v2"] == "" || m["v"] == m["v2"] }
	always := func(_ *fileCtx, _ map[string]string) bool { return true }
	sq := `(?:'/'|"/")`
	dsq := `(?:'//'|"//")`
	litPrefix := `(?P<l>'[^'\\]*'|"[^"\\]*")`

	// ---- Python
	pyForms = append(pyForms, pair("py.digits",
		v+`\.(?:isdigit|isdecimal|isnumeric)\(\s*\)`,
		`not\s+`+v+`\.(?:isdigit|isdecimal|isnumeric)\(\s*\)`, false, always)...)
	pyColl := `(?:(?P<c>` + identRE + `)|\[\s*` + litListRE + `\s*\]|\{\s*` + litListRE + `\s*\}|\(\s*` + litRE + `\s*,(?:\s*` + litRE + `\s*,?)*\s*\))`
	pyForms = append(pyForms, guardForm{id: "py.in-const", re: regexp.MustCompile(`^` + v + `\s+in\s+` + pyColl + `$`), check: memberCheck})
	pyForms = append(pyForms, guardForm{id: "py.in-const", re: regexp.MustCompile(`^` + v + `\s+not\s+in\s+` + pyColl + `$`), reject: true, check: memberCheck})
	pyForms = append(pyForms, guardForm{id: "py.in-const", re: regexp.MustCompile(`^not\s+` + v + `\s+in\s+` + pyColl + `$`), reject: true, check: memberCheck})
	pyRe := `re\.(?P<fn>fullmatch|match|search)\(\s*r?(?:'(?P<p1>[^'"]*)'|"(?P<p2>[^'"]*)")\s*,\s*` + v + `\s*\)`
	pyReCheck := func(_ *fileCtx, m map[string]string) bool {
		p := m["p1"]
		if p == "" {
			p = m["p2"]
		}
		return pyPatternSafe(m["fn"], p)
	}
	pyForms = append(pyForms, pair("py.fullmatch", pyRe, `not\s+`+pyRe, false, pyReCheck)...)
	pyForms = append(pyForms, pair("py.fullmatch", pyRe+`\s+is\s+not\s+None`, pyRe+`\s+is\s+None`, false, pyReCheck)...)
	pyForms = append(pyForms, pair("py.eq", v+`\s*==\s*`+litRE, v+`\s*!=\s*`+litRE, false, always)...)
	pyForms = append(pyForms, pair("py.redirect",
		v+`\.startswith\(\s*`+sq+`\s*\)\s+and\s+not\s+`+v2+`\.startswith\(\s*`+dsq+`\s*\)`,
		`not\s+`+v+`\.startswith\(\s*`+sq+`\s*\)\s+or\s+`+v2+`\.startswith\(\s*`+dsq+`\s*\)`, true, sameV)...)
	pyForms = append(pyForms, pair("py.redirect-prefix",
		v+`\.startswith\(\s*`+litPrefix+`\s*\)`,
		`not\s+`+v+`\.startswith\(\s*`+litPrefix+`\s*\)`, true,
		func(_ *fileCtx, m map[string]string) bool { return safeRedirectPrefix(m["l"]) })...)

	// ---- JavaScript / TypeScript
	jsRe := `/\^(?P<p>.+)\$/[iu]*\.test\(\s*` + v + `\s*\)`
	jsReCheck := func(_ *fileCtx, m map[string]string) bool { return safeCharsPlus(m["p"]) }
	jsForms = append(jsForms, pair("js.safe-re", jsRe, `!\s*`+jsRe, false, jsReCheck)...)
	jsMember := `(?:(?P<c>` + identRE + `)|\[\s*` + litListRE + `\s*\])\.(?:includes|has)\(\s*` + v + `\s*\)`
	jsForms = append(jsForms, pair("js.includes", jsMember, `!\s*`+jsMember, false, memberCheck)...)
	jsForms = append(jsForms, pair("js.eq", v+`\s*===\s*`+litRE, v+`\s*!==\s*`+litRE, false, always)...)
	jsForms = append(jsForms, pair("js.redirect",
		v+`\.startsWith\(\s*`+sq+`\s*\)\s*&&\s*!\s*`+v2+`\.startsWith\(\s*`+dsq+`\s*\)`,
		`!\s*`+v+`\.startsWith\(\s*`+sq+`\s*\)\s*\|\|\s*`+v2+`\.startsWith\(\s*`+dsq+`\s*\)`, true, sameV)...)
	jsForms = append(jsForms, pair("js.redirect-prefix",
		v+`\.startsWith\(\s*`+litPrefix+`\s*\)`,
		`!\s*`+v+`\.startsWith\(\s*`+litPrefix+`\s*\)`, true,
		func(_ *fileCtx, m map[string]string) bool { return safeRedirectPrefix(m["l"]) })...)

	// ---- Java
	javaMatches := v + `\.matches\(\s*"(?P<p>(?:[^"\\]|\\.)*)"\s*\)`
	javaMatchCheck := func(_ *fileCtx, m map[string]string) bool {
		p := javaUnescape(m["p"])
		return safeCharsPlus(p) || literalOnlyRegex(p)
	}
	javaForms = append(javaForms, pair("java.matches", javaMatches, `!\s*`+javaMatches, false, javaMatchCheck)...)
	// Pattern.matches("<regex>", x): same semantics as x.matches("<regex>").
	javaPMatches := `Pattern\.matches\(\s*"(?P<p>(?:[^"\\]|\\.)*)"\s*,\s*` + v + `\s*\)`
	javaForms = append(javaForms, pair("java.pattern-matches", javaPMatches, `!\s*`+javaPMatches, false, javaMatchCheck)...)
	javaContains := `(?P<c>` + identRE + `)\.contains\(\s*` + v + `\s*\)`
	javaForms = append(javaForms, pair("java.contains", javaContains, `!\s*`+javaContains, false, memberCheck)...)
	javaEq := `"(?:[^"\\]|\\.)*"\.equals\(\s*` + v + `\s*\)`
	javaForms = append(javaForms, pair("java.eq", javaEq, `!\s*`+javaEq, false, always)...)
}

func (fc *fileCtx) formsFor() []guardForm {
	switch fc.lang {
	case core.LangPython:
		return pyForms
	case core.LangJavaScript, core.LangTypeScript:
		return jsForms
	case core.LangJava:
		return javaForms
	}
	return nil
}

// matchGuard returns the variable a condition guards, for the polarity wanted
// (reject=false: the condition holding means the variable is safe).
func (fc *fileCtx) matchGuard(cond string, reject, redirect bool) (string, bool) {
	for _, f := range fc.formsFor() {
		if f.reject != reject || (f.redirectOnly && !redirect) {
			continue
		}
		m := groups(f.re, cond)
		if m == nil {
			continue
		}
		if f.check != nil && !f.check(fc, m) {
			continue
		}
		if m["v"] != "" {
			return m["v"], true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// reassignment

func (g *guardState) reassignRE(v string) *regexp.Regexp {
	if re, ok := g.reassign[v]; ok {
		return re
	}
	if g.reassign == nil {
		g.reassign = map[string]*regexp.Regexp{}
	}
	q := regexp.QuoteMeta(v)
	pat := `(?:\b` + q + `\b\s*(?:[-+*/%&|^]|<<|>>|\*\*|//|\?\?|&&|\|\|)?=(?:[^=]|$)` +
		`|\b` + q + `\b\s*:=` +
		`|\b` + q + `\b\s*(?:\+\+|--)|(?:\+\+|--)\s*\b` + q + `\b` +
		`|(?m:^[ \t]*(?:[\w.*]+[ \t]*,[ \t]*)*\b` + q + `\b(?:[ \t]*,[ \t]*[\w.*]+)*[ \t]*=[^=])` +
		`|(?m:^[ \t]*[(\[][^\n=]*\b` + q + `\b[^\n=]*[)\]][ \t]*=[^=])` +
		`|\b` + q + `\b[^\n\[\]]*[\]}]\s*=[^=]` +
		`|\b(?:for|as|del|let|const|var|global|nonlocal|catch|except)\b[^\n:;{=]*\b` + q + `\b)`
	re := regexp.MustCompile(pat)
	g.reassign[v] = re
	return re
}

func (fc *fileCtx) reassigned(v string, from, to int) bool {
	if from < 0 {
		from = 0
	}
	if to > len(fc.src) {
		to = len(fc.src)
	}
	if from >= to {
		return false
	}
	return fc.guard.reassignRE(v).Match(fc.src[from:to])
}

// ---------------------------------------------------------------------------
// the guard check

func isFunc(n *ir.IRNode) bool { return n.Kind == ir.NodeKindFunction }

func isAncestor(anc, n *ir.IRNode) bool {
	for p := n; p != nil; p = p.Parent {
		if p == anc {
			return true
		}
	}
	return false
}

// guardsClean reports whether argument node a of sink is neutralised by a
// branch guard, a constant-table lookup or a constant redirect prefix.
func (fc *fileCtx) guardsClean(a, sink *ir.IRNode, kind taint.SinkKind, kinded bool) bool {
	if fc.src == nil || a == nil || sink == nil || a == sink {
		return false
	}
	redirect := kinded && kind == taint.KindRedirect
	if kinded && (kind == taint.KindURL || kind == taint.KindRedirect) && fc.fixedOriginURL(a, sink) {
		return true
	}
	if a.Kind != ir.NodeKindIdentifier {
		return false
	}
	if fc.underConstTableLookup(a, sink) {
		return true
	}
	return fc.branchGuarded(a, sink, redirect)
}

// branchGuarded implements forms (1) then-branch and (2) early exit, with the
// reassignment rule (3).
func (fc *fileCtx) branchGuarded(a, sink *ir.IRNode, redirect bool) bool {
	if len(fc.formsFor()) == 0 {
		return false
	}
	v := a.Text
	sinkStart, _, ok := fc.span(sink)
	if !ok {
		return false
	}
	if as, _, ok := fc.span(a); ok && as < sinkStart {
		sinkStart = as
	}
	fc.index()

	// Loops between the sink and its function that do not contain a candidate
	// guard are checked wholesale once a guard is found.
	var loops []*ir.IRNode
	child := a
	var fnRoot *ir.IRNode
	for p := a.Parent; p != nil; child, p = p, p.Parent {
		if isFunc(p) || p.Kind == ir.NodeKindModule {
			fnRoot = p
			break
		}
		if p.Kind == ir.NodeKindFor || p.Kind == ir.NodeKindWhile {
			loops = append(loops, p)
		}
	}
	if fnRoot == nil {
		return false
	}
	voidedByLoop := func(guard *ir.IRNode) bool {
		for _, l := range loops {
			if isAncestor(l, guard) {
				continue
			}
			ls, le, ok := fc.span(l)
			if !ok || fc.reassigned(v, ls, le) {
				return true
			}
		}
		return false
	}

	child = a
	for p := a.Parent; p != nil; child, p = p, p.Parent {
		// (1) then-branch.
		if p.Kind == ir.NodeKindIf {
			if gi := fc.parseIf(p); gi.ok && gi.body == child {
				if gv, ok := fc.matchGuard(gi.cond, false, redirect); ok && gv == v &&
					!fc.reassigned(v, gi.condEnd, sinkStart) && !voidedByLoop(p) {
					return true
				}
			}
		}
		// (2) early exit among earlier siblings of the block holding the sink.
		if p.Kind == ir.NodeKindBlock || p.Kind == ir.NodeKindModule {
			for _, sib := range p.Children {
				if sib == child {
					break
				}
				if sib.Kind != ir.NodeKindIf {
					continue
				}
				gi := fc.parseIf(sib)
				if !gi.ok || gi.hasElse || !gi.terminal {
					continue
				}
				if gv, ok := fc.matchGuard(gi.cond, true, redirect); ok && gv == v &&
					!fc.reassigned(v, gi.ifEnd, sinkStart) && !voidedByLoop(sib) {
					return true
				}
			}
		}
		if p == fnRoot {
			break
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// constant names and tables

var (
	constRHSStart = regexp.MustCompile(`^(?:[\[\{\(]|frozenset\(|set\(|tuple\(|Set\.of\(|List\.of\(|Arrays\.asList\(|Map\.of\(|new\s+Set\()`)
	ctorWords     = map[string]bool{"frozenset": true, "set": true, "tuple": true, "Set": true, "List": true, "Map": true, "Arrays": true, "of": true, "asList": true, "new": true}
	ctorCallees   = map[string]bool{"frozenset": true, "set": true, "tuple": true, "Set.of": true, "List.of": true, "Map.of": true, "Arrays.asList": true, "Set": true}
	javaFinalLine = regexp.MustCompile(`\bfinal\b`)
)

// isConstName reports whether name is a constant collection: assigned exactly
// once in the file outside any function, to a literal-only collection, and
// never mutated. WP8's ConstTables (when present) count too.
func (fc *fileCtx) guardConstName(name string) bool {
	if fc.constTables[name] {
		return true
	}
	g := &fc.guard
	if r, ok := g.consts[name]; ok {
		return r > 0
	}
	if g.consts == nil {
		g.consts = map[string]int8{}
	}
	res := fc.computeConstName(name)
	if res {
		g.consts[name] = 1
	} else {
		g.consts[name] = -1
	}
	return res
}

func (fc *fileCtx) computeConstName(name string) bool {
	if fc.src == nil {
		return false
	}
	fc.index()
	as := fc.assigns[name]
	if len(as) != 1 || fc.bound[name] {
		return false
	}
	n := as[0]
	for p := n.Parent; p != nil; p = p.Parent {
		if isFunc(p) {
			return false
		}
		if p.Kind == ir.NodeKindClass && fc.lang != core.LangJava {
			return false
		}
	}
	eq := -1
	for i, c := range n.Children {
		if gLeaf(c) && c.Text == "=" {
			eq = i
			break
		}
	}
	if eq < 0 || eq+1 >= len(n.Children) {
		return false
	}
	rhs := n.Children[eq+1:]
	rs, _, ok := fc.span(rhs[0])
	_, re, ok2 := fc.span(rhs[len(rhs)-1])
	if !ok || !ok2 || re < rs {
		return false
	}
	if !constRHSStart.Match(fc.src[rs:min(re, rs+30)]) {
		return false
	}
	if fc.lang == core.LangJava {
		ls, _ := fc.offset(n.Location.StartLine, 0)
		if !javaFinalLine.Match(fc.src[ls:min(rs, len(fc.src))]) {
			return false
		}
	}
	for _, r := range rhs {
		okTree := true
		ir.Walk(r, func(d *ir.IRNode) bool {
			switch d.Kind {
			case ir.NodeKindLiteral:
				for _, x := range ir.Descendants(d) {
					if x.Kind != ir.NodeKindUnknown {
						okTree = false
					}
				}
				return false
			case ir.NodeKindUnknown, ir.NodeKindAttribute:
			case ir.NodeKindKeywordArg:
				if fc.lang == core.LangPython && len(d.Children) > 0 && d.Children[0].Kind == ir.NodeKindIdentifier {
					okTree = false
				}
			case ir.NodeKindIdentifier:
				isKey := d.Parent != nil && d.Parent.Kind == ir.NodeKindKeywordArg && len(d.Parent.Children) > 0 && d.Parent.Children[0] == d && fc.lang != core.LangPython
				if !isKey && !ctorWords[d.Text] {
					okTree = false
				}
			case ir.NodeKindCall:
				if !ctorCallees[calleeTextFor(d, fc.lang)] {
					okTree = false
				}
			default:
				okTree = false
			}
			return okTree
		})
		if !okTree {
			return false
		}
	}
	q := regexp.QuoteMeta(name)
	mut := regexp.MustCompile(`\b` + q + `\s*\[[^\]\n]*\]\s*(?:[-+*/|&^%]?=[^=]|\+\+|--)` +
		`|\b` + q + `\s*\.\s*(?:update|add|append|extend|push|put|putAll|set|remove|pop|popitem|clear|discard|insert|setdefault|delete|sort|reverse|splice|shift|unshift|fill|copyWithin|assign|difference_update|intersection_update|symmetric_difference_update)\s*\(` +
		`|\bdel\s+` + q + `\b|\bObject\s*\.\s*assign\s*\(\s*` + q + `\b|\b` + q + `\s*(?:\|=|&=|\+=|-=|\^=)`)
	return !mut.Match(fc.src)
}

// underConstTableLookup: identifier a is the key in NAME[a] or NAME.get(a) /
// NAME.getOrDefault(a, ...) where NAME is a constant table. Python, JS, TS.
func (fc *fileCtx) underConstTableLookup(a, sink *ir.IRNode) bool {
	if fc.lang != core.LangPython && fc.lang != core.LangJavaScript && fc.lang != core.LangTypeScript {
		return false
	}
	p := a.Parent
	if p == nil || p == sink {
		return false
	}
	idx := -1
	for i, c := range p.Children {
		if c == a {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false
	}
	// NAME[a]
	if idx >= 2 && idx+1 < len(p.Children) &&
		gLeaf(p.Children[idx-1]) && p.Children[idx-1].Text == "[" &&
		gLeaf(p.Children[idx+1]) && p.Children[idx+1].Text == "]" &&
		p.Children[idx-2].Kind == ir.NodeKindIdentifier && len(p.Children) == 4 {
		return fc.guardConstName(p.Children[idx-2].Text)
	}
	// NAME.get(a ...) : a is the first argument of the wrapper.
	call := p.Parent
	if call != nil && call.Kind == ir.NodeKindCall && len(call.Children) >= 2 && call.Children[1] == p &&
		idx == 1 && gLeaf(p.Children[0]) && p.Children[0].Text == "(" {
		callee := call.Children[0]
		if callee.Kind == ir.NodeKindAttribute && len(callee.Children) >= 2 {
			obj := callee.Children[0]
			meth := callee.Children[len(callee.Children)-1]
			if obj.Kind == ir.NodeKindIdentifier && meth.Kind == ir.NodeKindIdentifier &&
				(meth.Text == "get" || meth.Text == "getOrDefault") && fc.guardConstName(obj.Text) {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// literal-only regexes (Phase 3, WP8)

// escLiteral matches a backslash followed by a non-alphanumeric character: an
// escaped literal such as `\.` or `\/`. Alphanumeric escapes (`\d`, `\Q`) are
// not literals and stay in place so they trip the metacharacter check.
var escLiteral = regexp.MustCompile(`\\[^A-Za-z0-9]`)

// literalOnlyRegex reports whether a (Java-unescaped) regex matches exactly
// one constant string: once escaped literals are removed it holds no regex
// metacharacter. String.matches and Pattern.matches anchor to the whole
// input, so the guarded variable then equals that constant.
func literalOnlyRegex(p string) bool {
	if p == "" {
		return false
	}
	rest := escLiteral.ReplaceAllString(p, "")
	return !strings.ContainsAny(rest, `\.[](){}*+?|^$`)
}

// ---------------------------------------------------------------------------
// fixed-origin URLs (URL and redirect sinks only)

const originExpr = `(?:(?:window\.|document\.)?location\.origin)`
const litHostRE = `https?://[^/?#@\\'"` + "`" + `\s{}$]+/`

var (
	// location.origin + "/x..." (the literal must not start "//" or "/\").
	originConcat = regexp.MustCompile(`^` + originExpr + `\s*\+\s*(?:'/[^/\\']|"/[^/\\"])`)
	originTmpl   = regexp.MustCompile("^`\\$\\{\\s*" + originExpr + "\\s*\\}/[^/\\\\]")
	// "scheme://host/..." + x, `scheme://host/${x}`, f"scheme://host/{x}".
	litConcat  = regexp.MustCompile(`^(?:'` + litHostRE + `[^'\\]*'|"` + litHostRE + `[^"\\]*")\s*\+`)
	litTmpl    = regexp.MustCompile("^`" + litHostRE + "[^`]*\\$\\{")
	litFString = regexp.MustCompile(`^[fF](?:'` + litHostRE + `[^'\\{]*\{|"` + litHostRE + `[^"\\{]*\{)`)
	urlMutate  = `\.(?:host|hostname|href|origin|protocol|port)\s*=[^=]`
)

// topLevelClean refuses text with an operator that could change which operand
// starts the URL (ternary, ||, &&, comparison, comma, assignment) outside
// string literals and brackets.
func topLevelClean(t string) bool {
	var quote byte
	depth := 0
	for i := 0; i < len(t); i++ {
		c := t[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '?', '|', '&', '=', '<', '>', ',', ';':
			if depth == 0 {
				return false
			}
		}
	}
	return quote == 0 && depth == 0
}

// fixedOriginURL reports whether sink argument a is a string built on a fixed
// origin: location.origin followed by a "/..." literal, or a literal
// scheme://host/ prefix, so only path and query are attacker-influenced. An
// identifier is followed to its single assignment. The destination host is
// then not attacker-controlled; a path walk on that host stays tolerated.
func (fc *fileCtx) fixedOriginURL(a, sink *ir.IRNode) bool {
	if fc.src == nil || a == nil || a == sink {
		return false
	}
	// The scan visits sub-expressions of the argument too (the tainted part
	// of "origin + '/x?' + t" is the identifier t), so test a and each
	// enclosing expression up to the sink, never crossing another call.
	for p := a; p != nil && p != sink; p = p.Parent {
		if p != a && p.Kind == ir.NodeKindCall {
			break
		}
		if fc.fixedOriginNode(p) {
			return true
		}
	}
	return false
}

func (fc *fileCtx) fixedOriginNode(a *ir.IRNode) bool {
	if fc.src == nil || a == nil {
		return false
	}
	js := fc.lang == core.LangJavaScript || fc.lang == core.LangTypeScript
	var text string
	if a.Kind == ir.NodeKindIdentifier {
		fc.index()
		as := fc.assigns[a.Text]
		if len(as) != 1 || fc.bound[a.Text] {
			return false
		}
		n := as[0]
		eq := -1
		for i, c := range n.Children {
			if gLeaf(c) && c.Text == "=" {
				eq = i
				break
			}
		}
		if eq < 0 || eq+1 >= len(n.Children) {
			return false
		}
		rs, _, ok := fc.span(n.Children[eq+1])
		_, re, ok2 := fc.span(n.Children[len(n.Children)-1])
		if !ok || !ok2 || re < rs {
			return false
		}
		text = string(fc.src[rs:re])
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(a.Text) + urlMutate).Match(fc.src) {
			return false
		}
	} else {
		s, e, ok := fc.span(a)
		if !ok {
			return false
		}
		text = string(fc.src[s:e])
	}
	text = strings.TrimSpace(stripOuterParens(text))
	if text == "" || hasComment(text) || !topLevelClean(text) {
		return false
	}
	switch {
	case js && (originConcat.MatchString(text) || originTmpl.MatchString(text) || litTmpl.MatchString(text)):
		return true
	case litConcat.MatchString(text):
		return true
	case fc.lang == core.LangPython && litFString.MatchString(text):
		return true
	}
	return false
}
