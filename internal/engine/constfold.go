package engine

import (
	"regexp"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
)

// fcConstEnv is the file-level half of the constant fold (taint.ConstEnv):
// module constants and constant-object member chains. Every answer errs
// toward "not constant" when the file gives any reason to doubt it.
type fcConstEnv struct{ fc *fileCtx }

// ConstIdent: a bare identifier bound exactly once in the whole file, at module
// level, to a literal, and never rebound as a parameter, loop variable or
// augmented target. An identifier that is the member name of an attribute
// (obj.NAME) is not a binding reference.
func (e fcConstEnv) ConstIdent(n *ir.IRNode) bool {
	fc := e.fc
	if n.Kind != ir.NodeKindIdentifier || fc.consts == nil {
		return false
	}
	if n.Parent != nil && n.Parent.Kind == ir.NodeKindAttribute {
		return false
	}
	if _, ok := fc.consts[n.Text]; !ok {
		return false
	}
	fc.index()
	if fc.bound[n.Text] {
		return false
	}
	// fc.consts also records interpolated strings (f"..{x}", "..$x"): the one
	// assignment must itself be a literal with nothing interpolated.
	as := fc.assigns[n.Text]
	if len(as) != 1 || len(as[0].Children) == 0 {
		return false
	}
	rhs := as[0].Children[len(as[0].Children)-1]
	return rhs.Kind == ir.NodeKindLiteral && taint.IsConstExpr(fc.lang, rhs, nil)
}

// ConstMember: a.b.c where a is a module-level `const` bound once to an
// object literal, the path resolves through nested object literals to a plain
// literal, and no member of a is assigned, deleted, aliased or handed to
// another function anywhere in the file (see constObjectSafe).
func (e fcConstEnv) ConstMember(n *ir.IRNode) bool {
	fc := e.fc
	if !isJSLike(fc.lang) || fc.src == nil {
		return false
	}
	segs, ok := memberChain(n)
	if !ok || len(segs) < 2 {
		return false
	}
	return fc.constObjectSafe(segs[0]) && fc.resolveConstObject(segs[0], segs[1:])
}

// memberChain flattens a.b.c into its names. Computed access and calls break
// the chain.
func memberChain(n *ir.IRNode) ([]string, bool) {
	switch n.Kind {
	case ir.NodeKindIdentifier:
		return []string{n.Text}, true
	case ir.NodeKindAttribute:
		var segs []string
		for _, c := range n.Children {
			switch c.Kind {
			case ir.NodeKindIdentifier, ir.NodeKindAttribute:
				s, ok := memberChain(c)
				if !ok {
					return nil, false
				}
				segs = append(segs, s...)
			case ir.NodeKindUnknown:
				if c.Text != "." || len(c.Children) != 0 {
					return nil, false
				}
			default:
				return nil, false
			}
		}
		return segs, len(segs) > 0
	}
	return nil, false
}

// resolveConstObject follows path through the single object-literal
// initializer of root and reports whether it ends at an interpolation-free
// literal.
func (fc *fileCtx) resolveConstObject(root string, path []string) bool {
	fc.ensureJS()
	fc.index()
	decls := fc.objDecls[root]
	if len(decls) != 1 || len(fc.assigns[root]) != 1 || fc.bound[root] {
		return false
	}
	as := fc.assigns[root][0]
	// module level only, declared with const
	for p := as.Parent; p != nil; p = p.Parent {
		if isFunc(p) || p.Kind == ir.NodeKindClass {
			return false
		}
	}
	if as.Parent == nil || len(as.Parent.Children) == 0 || as.Parent.Children[0].Text != "const" {
		return false
	}
	obj := decls[0]
	for i, seg := range path {
		var next *ir.IRNode
		for _, c := range obj.Children {
			if c.Kind != ir.NodeKindKeywordArg || len(c.Children) < 3 {
				continue
			}
			key := c.Children[0]
			name := key.Text
			if key.Kind == ir.NodeKindLiteral {
				name = key.Text
			} else if key.Kind != ir.NodeKindIdentifier {
				continue
			}
			if name == seg {
				if next != nil {
					return false // duplicate key
				}
				next = c.Children[len(c.Children)-1]
			}
		}
		if next == nil {
			return false
		}
		last := i == len(path)-1
		if last {
			return next.Kind == ir.NodeKindLiteral && taint.IsConstExpr(fc.lang, next, nil)
		}
		if !isObjectLiteral(next) {
			return false
		}
		obj = next
	}
	return false
}

// constObjectSafe reports whether every mention of root in the file is a
// read that ends at a literal leaf of its initializer. A write to any member,
// an increment, a delete, Object.assign(root), passing root (or one of its
// sub-objects) anywhere, or aliasing a sub-object all fail it, so a "constant"
// object that is mutated later stays an ordinary, taintable value.
func (fc *fileCtx) constObjectSafe(root string) bool {
	if fc.constObj == nil {
		fc.constObj = map[string]bool{}
	}
	if v, ok := fc.constObj[root]; ok {
		return v
	}
	ok := fc.computeConstObjectSafe(root)
	fc.constObj[root] = ok
	return ok
}

var (
	memberTail = regexp.MustCompile(`^(?:\s*\.\s*[A-Za-z_$][\w$]*)+`)
	mutatingOp = regexp.MustCompile(`^\s*(?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)?=(?:[^=]|$)|^\s*(?:\+\+|--)`)
)

func (fc *fileCtx) computeConstObjectSafe(root string) bool {
	src := string(fc.src)
	idRE := regexp.MustCompile(`(^|[^\w$.])` + regexp.QuoteMeta(root) + `([^\w$]|$)`)
	locs := idRE.FindAllStringSubmatchIndex(src, -1)
	declSeen := false
	for _, m := range locs {
		rootStart, rootEnd := m[3], m[4]
		before := strings.TrimRight(src[:rootStart], " \t")
		if strings.HasSuffix(before, "const") || strings.HasSuffix(before, "let") || strings.HasSuffix(before, "var") {
			if declSeen {
				return false
			}
			declSeen = true
			continue
		}
		rest := src[rootEnd:]
		tail := memberTail.FindString(rest)
		if tail == "" {
			return false // bare use: passed, aliased, spread, assigned over
		}
		after := rest[len(tail):]
		if mutatingOp.MatchString(after) || strings.HasPrefix(strings.TrimLeft(after, " \t"), "(") {
			return false
		}
		if strings.HasPrefix(strings.TrimLeft(after, " \t"), "[") {
			return false // a computed step: a.b[k]
		}
		segs := strings.FieldsFunc(tail, func(r rune) bool { return r == '.' || r == ' ' || r == '\t' })
		if !fc.resolveConstObject(root, segs) {
			return false
		}
	}
	// `++x.y`, `delete x.y`
	if regexp.MustCompile(`(?:\+\+|--|\bdelete)\s*` + regexp.QuoteMeta(root) + `\b`).MatchString(src) {
		return false
	}
	return declSeen
}

// isConstExpr is the engine's use of the shared fold.
func (fc *fileCtx) isConstExpr(n *ir.IRNode) bool {
	if fc.opts.Legacy {
		return false
	}
	return taint.IsConstExpr(fc.lang, n, fcConstEnv{fc})
}

// underConstExpr reports whether identifier (or other node) a, an argument
// descendant of sink, sits inside a sub-expression whose value the attacker
// cannot choose: a composite that folds to a constant (a conditional of
// constants, a constant member chain, a concatenation of constants), so the
// tainted-looking name is only a condition; or, for a redirect or URL sink, a
// Flask url_for("<literal endpoint>", ...) call, an internal route whose host
// the server fixes. A non-literal endpoint does not qualify.
func (fc *fileCtx) underConstExpr(a, sink *ir.IRNode, kind taint.SinkKind, kinded bool) bool {
	if fc.opts.Legacy {
		return false
	}
	env := fcConstEnv{fc}
	for p := a; p != nil && p != sink; p = p.Parent {
		switch p.Kind {
		case ir.NodeKindLiteral:
			continue
		case ir.NodeKindCall:
			if p != a && fc.internalRouteCall(p, kind, kinded) {
				return true
			}
			continue
		}
		if taint.IsCompositeConstExpr(fc.lang, p, env) {
			return true
		}
	}
	return false
}

// internalRouteCall: url_for with a literal endpoint, reaching a redirect or
// URL sink.
func (fc *fileCtx) internalRouteCall(call *ir.IRNode, kind taint.SinkKind, kinded bool) bool {
	if fc.lang != core.LangPython || !kinded || (kind != taint.KindRedirect && kind != taint.KindURL) {
		return false
	}
	switch fc.canonicalAlias(calleeText(call)) {
	case "url_for", "flask.url_for":
	default:
		return false
	}
	args := argumentNodes(call)
	return len(args) > 0 && args[0].Kind == ir.NodeKindLiteral && taint.IsConstExpr(fc.lang, args[0], nil)
}

// isSanitizedConst is isConstPath with calls whose callee matches san counted
// as constant: a path or name assembled around a project sanitiser (a
// _sanitize_username(u) inside a fixed temp directory) cannot be steered out
// of that directory.
func (fc *fileCtx) isSanitizedConst(n *ir.IRNode, san *regexp.Regexp) bool {
	if fc.lang != core.LangPython || san == nil {
		return false
	}
	if fc.sanMemo == nil {
		fc.sanMemo = map[string]map[string]int8{}
	}
	key := san.String()
	memo, ok := fc.sanMemo[key]
	if !ok {
		memo = map[string]int8{}
		fc.sanMemo[key] = memo
	}
	prevSan, prevMu := fc.san, fc.constMu
	fc.index() // may (re)initialise constMu
	prevMu = fc.constMu
	fc.san, fc.constMu = san, memo
	defer func() { fc.san, fc.constMu = prevSan, prevMu }()
	return fc.isConstPath(n, 0)
}

// isCompositeConst is isConstExpr for forms beyond a bare literal; the plain
// literal case stays with isConstant.
func (fc *fileCtx) isCompositeConst(n *ir.IRNode) bool {
	if fc.opts.Legacy {
		return false
	}
	return taint.IsCompositeConstExpr(fc.lang, n, fcConstEnv{fc})
}

// literalConstSan is the f-string case of isConstPath under a sanitiser regex:
// the string is constant when every interpolated name is, and a call to a
// sanitiser (its arguments included) counts as a constant fragment.
func (fc *fileCtx) literalConstSan(n *ir.IRNode, depth int) bool {
	var walk func(d *ir.IRNode) bool
	walk = func(d *ir.IRNode) bool {
		switch d.Kind {
		case ir.NodeKindCall:
			return fc.san.MatchString(calleeText(d))
		case ir.NodeKindIdentifier:
			return fc.isConstName(d.Text, depth+1)
		}
		for _, c := range d.Children {
			if !walk(c) {
				return false
			}
		}
		return true
	}
	for _, c := range n.Children {
		if !walk(c) {
			return false
		}
	}
	return true
}
