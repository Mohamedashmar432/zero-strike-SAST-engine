package taint

import (
	"regexp"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// Flow-sensitive overlay (Phase 3, WP5).
//
// The taint map in BuildContext holds one verdict per variable name for the
// whole file. FlowMap is a second, position-indexed view of the same file: for
// one use of a name inside one function it answers "what is the value of this
// name at this point, provably?". The engine consults it where the name map
// disagrees with a provable ordering: cleaner when a clean or sanitized
// definition provably precedes the use, tainted when a matched-source
// definition provably reaches it first. Every answer the builder is not sure
// about is ok=false and the name map stands.
//
// A wrong answer here silently drops a true positive, so the whole file is a
// list of reasons to say ok=false. The positive claim is deliberately tiny:
//
//   - the latest definition that provably executes before the use (it sits in
//     a straight-line chain of blocks that also encloses the use) is
//     FlowClean (a scalar literal expression) or FlowSanitized (the whole RHS
//     is one catalogue sanitizer call), or is the function's own parameter
//     whose cross-file entry fact is clean;
//   - every definition that might also reach the use (a conditional one
//     between the dominating definition and the use, or a later one inside a
//     loop that also contains the use) is clean or sanitized as well, and the
//     facts are joined (sanitizer kinds intersect);
//   - nothing can rebind the name behind the builder's back (see poison).

// Point is a source position.
type Point struct{ Line, Col int }

func (p Point) before(q Point) bool {
	return p.Line < q.Line || (p.Line == q.Line && p.Col < q.Col)
}

// FlowState classifies the value of a name at a point.
type FlowState uint8

const (
	// FlowUnknown is "not proven"; the name map stands. At never returns it
	// with ok=true.
	FlowUnknown FlowState = iota
	// FlowClean is a value that cannot carry attacker data (a scalar literal
	// expression); safe for every sink kind.
	FlowClean
	// FlowSanitized is a value that went through a catalogue sanitizer; safe
	// for the sink kinds in Kinds only.
	FlowSanitized
	// FlowTainted is reserved for callers that want to record a proven taint;
	// the builder never produces it (anything not clean is FlowUnknown).
	FlowTainted
)

// FlowFact is the provable value of a name at a point.
type FlowFact struct {
	State FlowState
	// Kinds are the sink kinds a FlowSanitized value is safe for.
	Kinds SinkKindSet
	Weak  bool
}

// Covers reports whether the fact makes the value harmless for a sink of the
// given kind. honorPath and honorSQL mirror the rule filters of the same names.
func (f FlowFact) Covers(kind SinkKind, kinded, honorPath, honorSQL bool) bool {
	switch f.State {
	case FlowClean:
		return true
	case FlowSanitized:
		if kinded && f.Kinds.Has(kind) {
			return true
		}
		return (honorPath && f.Kinds.Has(KindPath)) || (honorSQL && f.Kinds.Has(KindSQL))
	}
	return false
}

type flowDef struct {
	node       *ir.IRNode // the assignment; nil for the parameter entry definition
	start, end Point
	fact       FlowFact
}

type funcFlow struct {
	node     *ir.IRNode
	defs     map[string][]*flowDef // source order
	entry    map[string]*flowDef   // parameters
	local    map[string]bool       // declared in this function (parameter or declaration)
	poisoned map[string]bool
}

// FlowMap is the per-function overlay. A nil *FlowMap answers ok=false.
type FlowMap struct {
	byFunc map[*ir.IRNode]*funcFlow
}

var simpleIdent = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)

// BuildFlow builds the overlay for file. It returns nil for languages other
// than Python, JavaScript, TypeScript and Java; view may be nil.
func BuildFlow(file *ir.IRFile, view xfile.FileView, directSrc map[*ir.IRNode]bool) *FlowMap {
	if file == nil || file.Root == nil {
		return nil
	}
	switch file.Language {
	case core.LangPython, core.LangJavaScript, core.LangTypeScript, core.LangJava:
	default:
		return nil
	}
	entries := byLang[file.Language]
	m := &FlowMap{byFunc: map[*ir.IRNode]*funcFlow{}}
	// Pass 1: one funcFlow per function, with its parameters as entry definitions.
	ir.Walk(file.Root, func(n *ir.IRNode) bool {
		if n.Kind != ir.NodeKindFunction {
			return true
		}
		ff := &funcFlow{
			node:     n,
			defs:     map[string][]*flowDef{},
			entry:    map[string]*flowDef{},
			local:    map[string]bool{},
			poisoned: map[string]bool{},
		}
		params, _ := n.Attrs["parameters"].([]string)
		var seeds []xfile.Fact
		haveSeeds := false
		if view != nil && len(params) > 0 {
			if s, ok := view.ParamSeeds(xfile.NodeKey(n.Location)); ok && len(s) == len(params) {
				seeds, haveSeeds = s, true
			}
		}
		for i, p := range params {
			if p == "" || p == "_" || !simpleIdent.MatchString(p) {
				continue
			}
			d := &flowDef{}
			if haveSeeds {
				d.fact = entryFact(seeds[i])
			}
			ff.entry[p] = d
			ff.local[p] = true
		}
		m.byFunc[n] = ff
		return true
	})
	// Pass 2: definitions, declarations and poison, attributed to the nearest
	// enclosing function. Walk order is source order, so defs are sorted.
	ir.Walk(file.Root, func(n *ir.IRNode) bool {
		switch n.Kind {
		case ir.NodeKindAssignment:
			owner, inClass := ownerOf(n)
			if owner == nil || inClass {
				return true
			}
			ff := m.byFunc[owner]
			if ff == nil {
				return true
			}
			recordDef(ff, n, entries, file.Language, directSrc[n])
			// An assignment in a nested function may rebind a name of every
			// enclosing function (nonlocal, JS closure assignment).
			for p := nearestFunc(owner); p != nil; p = nearestFunc(p) {
				if pf := m.byFunc[p]; pf != nil {
					lhs, _ := n.Attrs["lhs"].(string)
					for _, nm := range identToken.FindAllString(lhs, -1) {
						pf.poisoned[nm] = true
					}
				}
			}
		case ir.NodeKindIdentifier:
			if isBindingIdent(n) {
				if owner, _ := ownerOf(n); owner != nil {
					if ff := m.byFunc[owner]; ff != nil {
						ff.poisoned[n.Text] = true
					}
					for p := nearestFunc(owner); p != nil; p = nearestFunc(p) {
						if pf := m.byFunc[p]; pf != nil {
							pf.poisoned[n.Text] = true
						}
					}
				}
			}
		case ir.NodeKindUnknown:
			// global / nonlocal declarations and `del`.
			if len(n.Children) > 0 && len(n.Children[0].Children) == 0 {
				switch n.Children[0].Text {
				case "global", "nonlocal", "del", "delete":
					if owner, _ := ownerOf(n); owner != nil {
						if ff := m.byFunc[owner]; ff != nil {
							for _, c := range n.Children[1:] {
								if c.Kind == ir.NodeKindIdentifier {
									ff.poisoned[c.Text] = true
								}
							}
						}
					}
				}
			}
		}
		return true
	})
	return m
}

func entryFact(f xfile.Fact) FlowFact {
	if f.Level != xfile.Clean {
		return FlowFact{}
	}
	if f.Res >= xfile.Weak {
		if f.Except == 0 {
			return FlowFact{}
		}
		return FlowFact{State: FlowSanitized, Kinds: SinkKindSet(f.Except), Weak: f.Res == xfile.Weak}
	}
	return FlowFact{State: FlowClean}
}

// ownerOf returns the nearest enclosing function of n and whether a class body
// sits between them (the node then binds a class attribute, not a local).
func ownerOf(n *ir.IRNode) (fn *ir.IRNode, inClass bool) {
	for p := n.Parent; p != nil; p = p.Parent {
		switch p.Kind {
		case ir.NodeKindFunction:
			return p, inClass
		case ir.NodeKindClass:
			inClass = true
		}
	}
	return nil, inClass
}

func nearestFunc(n *ir.IRNode) *ir.IRNode {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Kind == ir.NodeKindFunction {
			return p
		}
	}
	return nil
}

// bindTokens are leaf tokens that mark a binding construct other than plain
// assignment: loop variables, `as` targets, catch/except parameters, walrus,
// pattern bindings, lambda parameters, comprehension targets.
var bindTokens = map[string]bool{
	"as": true, "catch": true, "except": true, ":=": true, "instanceof": true,
	"in": true, "of": true, "->": true, "=>": true, "lambda": true, "for": true,
	"foreach": true, "global": true, "nonlocal": true,
}

// isBindingIdent reports whether identifier n might be a binding occurrence
// other than an assignment target the builder tracks. It over-approximates:
// poisoning a name only costs a missed suppression.
func isBindingIdent(n *ir.IRNode) bool {
	p := n.Parent
	if p == nil {
		return false
	}
	if p.Kind == ir.NodeKindFor {
		return true
	}
	for i, a := 0, p; a != nil && i < 2; i, a = i+1, a.Parent {
		for _, c := range a.Children {
			if len(c.Children) == 0 && bindTokens[strings.TrimSpace(c.Text)] && c.Kind == ir.NodeKindUnknown {
				return true
			}
		}
	}
	return false
}

func recordDef(ff *funcFlow, n *ir.IRNode, entries []Sanitizer, lang core.Language, direct bool) {
	lhs, _ := n.Attrs["lhs"].(string)
	lhs = strings.TrimSpace(lhs)
	if lhs == "" {
		return
	}
	_, hasRhs := n.Attrs["rhs"]
	names := []string{lhs}
	simple := simpleIdent.MatchString(lhs)
	if !simple {
		names = nil
		if strings.Contains(lhs, ",") || strings.ContainsAny(lhs, "[]{}()") {
			// Tuple / destructuring: every identifier is rebound to something
			// the builder does not model.
			names = identToken.FindAllString(lhs, -1)
		} else {
			// Attribute or subscript target: binds no local.
			return
		}
	}
	declared := lang == core.LangPython || (n.Parent != nil && n.Parent.Kind == ir.NodeKindUnknown && len(n.Parent.Children) > 1 && n.Parent.Children[0] != n)
	for _, nm := range names {
		if declared {
			ff.local[nm] = true
		}
	}
	if !hasRhs {
		return // declaration only: no value is written
	}
	d := &flowDef{
		node:  n,
		start: Point{n.Location.StartLine, n.Location.StartCol},
		end:   Point{n.Location.EndLine, n.Location.EndCol},
	}
	aug, _ := n.Attrs["augmented"].(bool)
	if simple && !aug && len(n.Children) > 0 {
		rhs, _ := n.Attrs["rhs"].(string)
		rhsNode := n.Children[len(n.Children)-1]
		switch {
		case pureScalar(rhsNode):
			d.fact = FlowFact{State: FlowClean}
		case direct:
			d.fact = FlowFact{State: FlowTainted}
		default:
			if stripped, kinds, _, ok := stripSanitizerCalls(rhs, entries); ok && kinds != 0 && strings.TrimSpace(stripped) == "" && rhsNode.Kind == ir.NodeKindCall {
				d.fact = FlowFact{State: FlowSanitized, Kinds: kinds}
			}
		}
	}
	for _, nm := range names {
		dd := d
		if nm != lhs || !simple {
			dd = &flowDef{node: d.node, start: d.start, end: d.end}
		}
		ff.defs[nm] = append(ff.defs[nm], dd)
	}
}

var scalarWords = map[string]bool{"None": true, "True": true, "False": true, "null": true, "true": true, "false": true}

var scalarOps = map[string]bool{
	"(": true, ")": true, "+": true, "-": true, "*": true, "/": true, "%": true,
	"//": true, "**": true, "<<": true, ">>": true, "&": true, "|": true, "^": true,
}

// pureScalar reports whether n is an expression built only from string and
// number literals, the words None/True/False/null/true/false, parentheses and
// arithmetic operators: a value no request can reach, and not a collection
// (which a later append could taint without rebinding the name).
func pureScalar(n *ir.IRNode) bool {
	switch n.Kind {
	case ir.NodeKindLiteral:
		if strings.ContainsAny(n.Text, "{}$") || strings.HasPrefix(n.Text, "f\"") || strings.HasPrefix(n.Text, "f'") || strings.HasPrefix(n.Text, "F") {
			return false
		}
		if strings.HasPrefix(n.Text, "[") || strings.HasPrefix(n.Text, "(") {
			return false
		}
		for _, d := range ir.Descendants(n) {
			if d.Kind != ir.NodeKindUnknown || len(d.Children) > 0 {
				return false
			}
		}
		return true
	case ir.NodeKindIdentifier:
		return len(n.Children) == 0 && scalarWords[n.Text]
	case ir.NodeKindBinaryOp, ir.NodeKindUnknown:
		if len(n.Children) == 0 {
			return false
		}
		operands := 0
		for _, c := range n.Children {
			if len(c.Children) == 0 && c.Kind == ir.NodeKindUnknown {
				if !scalarOps[strings.TrimSpace(c.Text)] {
					return false
				}
				continue
			}
			if !pureScalar(c) {
				return false
			}
			operands++
		}
		return operands > 0
	}
	return false
}

// -------------------------------------------------------------------- query

var controlTokens = map[string]bool{
	"if": true, "else": true, "elif": true, "for": true, "while": true, "do": true,
	"try": true, "catch": true, "except": true, "finally": true, "switch": true,
	"case": true, "default": true, "?": true, "&&": true, "||": true,
	"??": true, "and": true, "or": true, "=>": true, "->": true, "lambda": true,
	"when": true, "match": true, "foreach": true, "unless": true, "until": true,
	"rescue": true, "ensure": true, "else if": true,
}

// transparent reports whether execution that reaches any statement under a
// also reaches the statements around it in order: a block or a statement
// wrapper, but not an if/loop/try/switch/arm or an expression operator.
func transparent(a *ir.IRNode) bool {
	switch a.Kind {
	case ir.NodeKindBlock, ir.NodeKindFunction, ir.NodeKindModule:
		return true
	case ir.NodeKindUnknown:
		for _, c := range a.Children {
			if len(c.Children) == 0 && controlTokens[strings.TrimSpace(c.Text)] {
				return false
			}
			// Java switch labels wrap the keyword one level down.
			if c.Kind == ir.NodeKindUnknown && len(c.Children) == 1 && len(c.Children[0].Children) == 0 && controlTokens[strings.TrimSpace(c.Children[0].Text)] {
				return false
			}
		}
		return true
	}
	return false
}

func isLoop(a *ir.IRNode) bool {
	switch a.Kind {
	case ir.NodeKindFor, ir.NodeKindWhile:
		return true
	case ir.NodeKindUnknown:
		for _, c := range a.Children {
			if len(c.Children) == 0 {
				switch strings.TrimSpace(c.Text) {
				case "for", "while", "do", "foreach":
					return true
				}
			}
		}
	}
	return false
}

func within(n, anc *ir.IRNode) bool {
	for p := n; p != nil; p = p.Parent {
		if p == anc {
			return true
		}
	}
	return false
}

// dominates reports whether the definition at d provably executes before use
// whenever use executes: d sits under a chain of transparent nodes up to a
// transparent common ancestor of d and use.
func dominates(d *flowDef, use *ir.IRNode) bool {
	if d.node == nil {
		return true // the parameter entry
	}
	anc := map[*ir.IRNode]bool{}
	for p := use.Parent; p != nil; p = p.Parent {
		anc[p] = true
	}
	for p := d.node.Parent; p != nil; p = p.Parent {
		if anc[p] {
			return transparent(p)
		}
		if !transparent(p) {
			return false
		}
	}
	return false
}

// nonKilling reports whether a definition that does not dominate the use can
// still be skipped on some path, so it cannot be relied on to overwrite what
// came before: every node between it and the common ancestor with the use is a
// straight-line wrapper, an `if` with no else/elif arm, or a `for` loop (which
// may run zero times).
func nonKilling(d *flowDef, use *ir.IRNode) bool {
	if d.node == nil {
		return false
	}
	anc := map[*ir.IRNode]bool{}
	for p := use.Parent; p != nil; p = p.Parent {
		anc[p] = true
	}
	for p := d.node.Parent; p != nil; p = p.Parent {
		if anc[p] {
			return transparent(p)
		}
		switch {
		case transparent(p):
		case p.Kind == ir.NodeKindIf && !hasElseArm(p):
		case p.Kind == ir.NodeKindFor:
		default:
			return false
		}
	}
	return false
}

func hasElseArm(ifn *ir.IRNode) bool {
	for _, c := range ifn.Children {
		if len(c.Children) == 0 {
			if t := strings.TrimSpace(c.Text); t == "else" || t == "elif" {
				return true
			}
			continue
		}
		if f := c.Children[0]; len(f.Children) == 0 {
			if t := strings.TrimSpace(f.Text); t == "else" || t == "elif" {
				return true
			}
		}
	}
	return false
}

// At returns the provable value of name at the use node, inside the function
// that encloses it. ok=false means "no claim; use the name map".
//
// FlowClean / FlowSanitized claim every definition that can reach the use is
// safe. FlowTainted claims a definition that is a matched source reaches the
// use along a path no later definition can have overwritten; the engine uses
// it only where the name map lost that taint to a later or foreign write.
func (m *FlowMap) At(use *ir.IRNode, name string) (FlowFact, bool) {
	if m == nil || use == nil || name == "" {
		return FlowFact{}, false
	}
	fn := nearestFunc(use)
	if fn == nil {
		return FlowFact{}, false
	}
	ff := m.byFunc[fn]
	if ff == nil || ff.poisoned[name] || !ff.local[name] {
		return FlowFact{}, false
	}
	u := Point{use.Location.StartLine, use.Location.StartCol}
	beforeUse := func(d *flowDef) bool { return d.end.before(u) || d.end == u }

	var dd *flowDef
	if e, ok := ff.entry[name]; ok {
		dd = e
	}
	defs := ff.defs[name]
	for _, d := range defs {
		if !beforeUse(d) || !dominates(d, use) {
			continue
		}
		if dd == nil || dd.node == nil || dd.end.before(d.end) {
			dd = d
		}
	}
	if dd == nil {
		return FlowFact{}, false
	}
	// Loops that enclose the use: a later definition inside one of them
	// reaches the use unless the dominating definition sits in that loop too.
	var loops []*ir.IRNode
	for p := use.Parent; p != nil && p != fn; p = p.Parent {
		if isLoop(p) {
			loops = append(loops, p)
		}
	}
	var cond, loopLater []*flowDef
	for _, d := range defs {
		if d == dd {
			continue
		}
		if beforeUse(d) {
			if dd.node == nil || dd.end.before(d.end) {
				cond = append(cond, d) // conditional, between the dominating definition and the use
			}
			continue
		}
		for _, lp := range loops {
			if within(d.node, lp) && (dd.node == nil || !within(dd.node, lp)) {
				loopLater = append(loopLater, d)
				break
			}
		}
	}

	// Safe: every definition that can reach the use is clean or sanitized.
	all := append(append([]*flowDef{dd}, cond...), loopLater...)
	safe := true
	join := FlowFact{}
	for _, d := range all {
		switch d.fact.State {
		case FlowClean:
			if join.State == FlowUnknown {
				join = d.fact
			}
		case FlowSanitized:
			switch join.State {
			case FlowUnknown, FlowClean:
				join = d.fact
			default:
				join.Kinds &= d.fact.Kinds
				join.Weak = join.Weak && d.fact.Weak
			}
		default:
			safe = false
		}
	}
	if safe && join.State != FlowUnknown && !(join.State == FlowSanitized && join.Kinds == 0) {
		return join, true
	}

	// Tainted: a matched-source definition reaches the use and every
	// conditional definition after the dominating one can be skipped.
	reachTainted := dd.fact.State == FlowTainted
	for _, d := range cond {
		if !nonKilling(d, use) {
			return FlowFact{}, false
		}
		if d.fact.State == FlowTainted {
			reachTainted = true
		}
	}
	if reachTainted {
		return FlowFact{State: FlowTainted}, true
	}
	return FlowFact{}, false
}

// skipNameMapWrite reports assignments that must not touch the name map: a
// declaration with no value (`name: str`, `String q;`) writes nothing, so it
// cannot "clean" a same-named parameter of another function. Class-body
// attributes get the same treatment for clean verdicts in classLevelClean.
func skipNameMapWrite(n *ir.IRNode) bool {
	_, hasRhs := n.Attrs["rhs"]
	return !hasRhs
}

// classLevel reports whether the nearest enclosing scope of n is a class body.
func classLevel(n *ir.IRNode) bool {
	for p := n.Parent; p != nil; p = p.Parent {
		switch p.Kind {
		case ir.NodeKindFunction:
			return false
		case ir.NodeKindClass:
			return true
		}
	}
	return false
}
