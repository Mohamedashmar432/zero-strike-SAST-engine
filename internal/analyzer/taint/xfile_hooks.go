package taint

import (
	"sort"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// xenv carries the cross-file view through one BuildContextWithOptions run.
// It is nil whenever Options.XFile is nil or Options.Legacy is set, and every
// hook below is skipped in that case, so the legacy path is untouched.
type xenv struct {
	view xfile.FileView
	pats languagePatterns
	// vars is Result.XFile: tainted variables whose taint came through a view fact.
	vars map[string]bool

	// Verdict side channels, reset at the start of every assignmentVerdict.
	crossed    bool // the true verdict crossed a file boundary
	weakResult bool // the true verdict came from a weak view fact
}

func newXEnv(o Options, pats languagePatterns) *xenv {
	if o.Legacy || o.XFile == nil {
		return nil
	}
	return &xenv{view: o.XFile, pats: pats, vars: map[string]bool{}}
}

func (x *xenv) reset() {
	if x != nil {
		x.crossed, x.weakResult = false, false
	}
}

// xfCallArgs returns a call's real positional arguments, in order. It mirrors
// the engine's argumentNodes: the grammar's punctuation is dropped and an
// argument_list wrapper is looked through.
func xfCallArgs(n *ir.IRNode) []*ir.IRNode {
	if n == nil || n.Kind != ir.NodeKindCall || len(n.Children) < 2 {
		return nil
	}
	candidates := n.Children[1:]
	for _, c := range n.Children {
		if c.Kind == ir.NodeKindUnknown && len(c.Children) >= 2 &&
			strings.TrimSpace(c.Children[0].Text) == "(" &&
			strings.TrimSpace(c.Children[len(c.Children)-1].Text) == ")" {
			candidates = c.Children
			break
		}
	}
	out := make([]*ir.IRNode, 0, len(candidates))
	for _, c := range candidates {
		if c.Kind == ir.NodeKindUnknown {
			switch strings.TrimSpace(c.Text) {
			case "(", ")", ",":
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

// calleeSpelling is the callee text as written, for locating the call in an
// assignment's rhs string.
func calleeSpelling(call *ir.IRNode) string {
	if s, _ := call.Attrs["callee_src"].(string); s != "" {
		return strings.TrimSpace(s)
	}
	return ""
}

func noRawPart(s xfile.Summary) bool {
	return !s.Src && !s.Weak && len(s.Params) == 0
}

// resolve returns the summary of a resolved call. ok=false means "behave as today".
func (x *xenv) resolve(call *ir.IRNode) (xfile.Summary, int, bool) {
	if x == nil || call == nil || call.Kind != ir.NodeKindCall {
		return xfile.Summary{}, 0, false
	}
	return x.view.Callee(xfile.NodeKey(call.Location))
}

// argFact evaluates one argument expression against the current maps: an
// inline source is Strong, a tainted identifier Strong or Weak by its tier, a
// residual identifier carries Res, anything else is Clean.
func (x *xenv) argFact(root *ir.IRNode, tainted, weak map[string]bool, residual map[string]Residual) xfile.Fact {
	f := xfile.Fact{Level: xfile.Clean}
	visit := func(d *ir.IRNode) {
		switch d.Kind {
		case ir.NodeKindIdentifier:
			switch {
			case tainted[d.Text]:
				lv := xfile.Strong
				if weak[d.Text] {
					lv = xfile.Weak
				}
				f = f.Join(xfile.Fact{Level: lv, XFile: x.vars[d.Text]})
			default:
				if r, ok := residual[d.Text]; ok {
					lv := xfile.Strong
					if r.Weak {
						lv = xfile.Weak
					}
					f = f.Join(xfile.Fact{Res: lv, Except: uint16(r.Except)})
				} else if matchesAny(x.pats.Sources, d.Text) {
					f = f.Join(xfile.Fact{Level: xfile.Strong})
				}
			}
		case ir.NodeKindCall:
			if src := calleeSpelling(d); src != "" && matchesAny(x.pats.Sources, src+"(") {
				f = f.Join(xfile.Fact{Level: xfile.Strong})
			}
		case ir.NodeKindAttribute:
			if d.Text != "" && matchesAny(x.pats.Sources, d.Text) {
				f = f.Join(xfile.Fact{Level: xfile.Strong})
			}
		}
	}
	visit(root)
	for _, d := range ir.Descendants(root) {
		visit(d)
	}
	return f
}

// callFact applies the callee's summary at a resolved call site.
func (x *xenv) callFact(call *ir.IRNode, tainted, weak map[string]bool, residual map[string]Residual) (xfile.Fact, bool) {
	sum, shift, ok := x.resolve(call)
	if !ok {
		return xfile.Fact{}, false
	}
	args := xfCallArgs(call)
	facts := make([]xfile.Fact, 0, len(args)+shift)
	for i := 0; i < shift; i++ {
		facts = append(facts, xfile.Fact{Level: xfile.Clean}) // bound receiver (self/cls)
	}
	for _, a := range args {
		facts = append(facts, x.argFact(a, tainted, weak, residual))
	}
	return sum.Apply(facts, true), true
}

// callVerdict is the cross-file counterpart of callTaintedViaSummary: the rhs
// is a call the view resolves (attribute callees included).
func (x *xenv) callVerdict(assignment *ir.IRNode, tainted, weak map[string]bool, residual map[string]Residual) (string, bool) {
	if x == nil || len(assignment.Children) == 0 {
		return "", false
	}
	call := assignment.Children[len(assignment.Children)-1]
	if call.Kind != ir.NodeKindCall {
		return "", false
	}
	f, ok := x.callFact(call, tainted, weak, residual)
	if !ok || f.Level < xfile.Weak {
		return "", false
	}
	x.crossed = f.XFile && f.Level == xfile.Strong
	x.weakResult = f.Level == xfile.Weak
	name := calleeSpelling(call)
	if name == "" {
		name = "call"
	}
	return name, true
}

// constCall reports whether the assignment's rhs is a call to a resolved
// function whose summary is constant.
func (x *xenv) constCall(assignment *ir.IRNode) bool {
	if x == nil || len(assignment.Children) == 0 {
		return false
	}
	call := assignment.Children[len(assignment.Children)-1]
	s, _, ok := x.resolve(call)
	return ok && s.Const
}

// stripHelpers blanks, in rhs, every outermost call the view resolves to a
// function that returns only a constant or only sanitizer-covered values (no
// raw part). The blanked text behaves like a catalogue sanitizer: Const
// covers every sink kind, a San part covers its kinds. strong reports a
// sanitized part that carries a real source. ok=false when nothing applied
// (including when a call could not be located in the text).
func (x *xenv) stripHelpers(n *ir.IRNode, rhs string) (stripped string, kinds SinkKindSet, removed string, strong, ok bool) {
	if x == nil || len(n.Children) == 0 || rhs == "" {
		return rhs, 0, "", false, false
	}
	var calls []*ir.IRNode
	var find func(c *ir.IRNode)
	find = func(c *ir.IRNode) {
		if c.Kind == ir.NodeKindCall {
			if s, _, found := x.resolve(c); found && noRawPart(s) && (s.Const || (s.San != nil && s.San.Kinds != 0)) {
				calls = append(calls, c)
				return
			}
		}
		for _, ch := range c.Children {
			find(ch)
		}
	}
	find(n.Children[len(n.Children)-1])
	if len(calls) == 0 {
		return rhs, 0, "", false, false
	}
	b := []byte(rhs)
	var rem strings.Builder
	kinds = AllKinds
	cursor := map[string]int{}
	for _, c := range calls {
		s, _, _ := x.resolve(c)
		name := calleeSpelling(c)
		if name == "" {
			continue
		}
		lo := -1
		for from := cursor[name]; from < len(rhs); {
			i := strings.Index(rhs[from:], name+"(")
			if i < 0 {
				break
			}
			i += from
			if i > 0 && (isNameStart(rhs[i-1]) || rhs[i-1] == '.') {
				from = i + 1
				continue
			}
			lo = i
			break
		}
		if lo < 0 {
			continue
		}
		end := closingParen(rhs, lo+len(name))
		if end < 0 {
			continue
		}
		hi := end + 1
		cursor[name] = hi
		rem.WriteString(rhs[lo:hi])
		rem.WriteByte(' ')
		for i := lo; i < hi; i++ {
			b[i] = ' '
		}
		if !s.Const {
			kinds &= SinkKindSet(s.San.Kinds)
			if s.San.Src {
				strong = true
			}
		}
		ok = true
	}
	if !ok {
		return rhs, 0, "", false, false
	}
	return string(b), kinds, rem.String(), strong, true
}

// collectSeeds gathers the view's per-parameter facts for every function it
// knows, joined by parameter name across the file (strong over weak over
// clean). Functions the view skipped (or whose parameter count disagrees with
// the IR) are returned in skipped and keep today's seeding rule.
func (x *xenv) collectSeeds(file *ir.IRFile) (joined map[string]xfile.Fact, order []string, handled map[*ir.IRNode]bool) {
	joined = map[string]xfile.Fact{}
	handled = map[*ir.IRNode]bool{}
	ir.Walk(file.Root, func(n *ir.IRNode) bool {
		if n.Kind != ir.NodeKindFunction {
			return true
		}
		params, _ := n.Attrs["parameters"].([]string)
		if len(params) == 0 {
			return true
		}
		facts, ok := x.view.ParamSeeds(xfile.NodeKey(n.Location))
		if !ok || len(facts) != len(params) {
			return true
		}
		handled[n] = true
		for i, p := range params {
			if p == "" || p == "_" {
				continue
			}
			if _, seen := joined[p]; !seen {
				order = append(order, p)
			}
			joined[p] = joined[p].Join(facts[i])
		}
		return true
	})
	sort.Strings(order)
	return joined, order, handled
}

// applySeeds writes the joined per-name facts onto the taint maps. It runs
// after today's seeding so a strong view fact is never overwritten by a weak
// one from a function the view skipped.
func (x *xenv) applySeeds(joined map[string]xfile.Fact, order []string, tainted map[string]bool, reasons map[string]string, weak map[string]bool, residual map[string]Residual) {
	for _, p := range order {
		f := joined[p]
		switch {
		case f.Level == xfile.Strong:
			if !(tainted[p] && !weak[p]) {
				if f.XFile {
					reasons[p] = "cross-file: called with untrusted data from another file (parameter " + p + ")"
				} else if reasons[p] == "" || weak[p] {
					reasons[p] = "request parameter " + p
				}
			}
			tainted[p] = true
			delete(weak, p)
			if f.XFile {
				x.vars[p] = true
			}
		case f.Level == xfile.Weak:
			if !tainted[p] {
				tainted[p] = true
				weak[p] = true
				reasons[p] = "unvalidated function parameter " + p
			}
		case f.Res >= xfile.Weak && !tainted[p]:
			residual[p] = Residual{Except: SinkKindSet(f.Except), Weak: f.Res == xfile.Weak}
		}
	}
}

// stripWithHelpers is stripSanitizerCalls plus the cross-file helpers: calls
// the view resolves to a constant or sanitizer-only function are blanked first
// and their kinds intersected with the catalogue's. With a nil xe it is
// exactly stripSanitizerCalls.
func stripWithHelpers(n *ir.IRNode, rhs string, entries []Sanitizer, xe *xenv, xstrong *bool) (string, SinkKindSet, string, bool) {
	if xe == nil {
		return stripSanitizerCalls(rhs, entries)
	}
	work, hk, hremoved, strong, hok := xe.stripHelpers(n, rhs)
	stripped, kinds, removed, ok := stripSanitizerCalls(work, entries)
	if !hok {
		return stripped, kinds, removed, ok
	}
	*xstrong = strong
	if ok {
		return stripped, kinds & hk, hremoved + " " + removed, true
	}
	return work, hk, hremoved, true
}
