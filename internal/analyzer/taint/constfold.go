package taint

import (
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
)

// ConstEnv resolves the names the structural fold cannot: a bare identifier
// bound once to a constant, and a member chain into a constant object. A nil
// ConstEnv means "nothing is resolvable", so only literals, groupings,
// conditionals and concatenations of those fold.
type ConstEnv interface {
	// ConstIdent reports whether the identifier node names a constant.
	ConstIdent(n *ir.IRNode) bool
	// ConstMember reports whether the attribute node (a.b.c) is a member chain
	// that can only ever evaluate to one literal.
	ConstMember(n *ir.IRNode) bool
}

// IsConstExpr reports whether expression n can only ever evaluate to a fixed
// value chosen by the program text: a literal with nothing interpolated, a
// parenthesised constant, a conditional whose two branches are both constant
// (the condition selects between them and never flows into the value, so a
// tainted condition does not taint the result), a concatenation of constants,
// and what env resolves. Anything it cannot prove is not constant.
func IsConstExpr(lang core.Language, n *ir.IRNode, env ConstEnv) bool {
	return isConstExpr(lang, n, env, 0)
}

// IsCompositeConstExpr is IsConstExpr restricted to expressions that are more
// than a bare literal; callers that already handle literals use it to avoid
// changing anything for the plain case.
func IsCompositeConstExpr(lang core.Language, n *ir.IRNode, env ConstEnv) bool {
	if n == nil || n.Kind == ir.NodeKindLiteral {
		return false
	}
	return isConstExpr(lang, n, env, 0)
}

func isConstExpr(lang core.Language, n *ir.IRNode, env ConstEnv, depth int) bool {
	if n == nil || depth > 16 {
		return false
	}
	switch n.Kind {
	case ir.NodeKindLiteral:
		for _, d := range ir.Descendants(n) {
			if d.Kind == ir.NodeKindIdentifier || d.Kind == ir.NodeKindCall || d.Kind == ir.NodeKindAttribute {
				return false
			}
		}
		return true
	case ir.NodeKindIdentifier:
		return env != nil && env.ConstIdent(n)
	case ir.NodeKindAttribute:
		return env != nil && env.ConstMember(n)
	case ir.NodeKindBinaryOp:
		// Concatenation only: every operator token must be + (or PHP's .).
		seen := false
		for _, c := range n.Children {
			if isLeafToken(c) {
				if c.Text != "+" && c.Text != "." {
					return false
				}
				continue
			}
			if !isConstExpr(lang, c, env, depth+1) {
				return false
			}
			seen = true
		}
		return seen
	case ir.NodeKindUnknown:
		if len(n.Children) == 3 && isLeafText(n.Children[0], "(") && isLeafText(n.Children[2], ")") {
			return isConstExpr(lang, n.Children[1], env, depth+1)
		}
		if a, b, ok := ternaryBranches(n); ok {
			return isConstExpr(lang, a, env, depth+1) && isConstExpr(lang, b, env, depth+1)
		}
	}
	return false
}

// ternaryBranches returns the two value operands of a conditional expression:
// `c ? a : b` (JS, TS, Java, C#, PHP) or `a if c else b` (Python).
func ternaryBranches(n *ir.IRNode) (a, b *ir.IRNode, ok bool) {
	if n.Kind != ir.NodeKindUnknown || len(n.Children) != 5 {
		return nil, nil, false
	}
	c := n.Children
	switch {
	case isLeafText(c[1], "?") && isLeafText(c[3], ":"):
		return c[2], c[4], true
	case isLeafText(c[1], "if") && isLeafText(c[3], "else"):
		return c[0], c[4], true
	}
	return nil, nil, false
}

func isLeafToken(n *ir.IRNode) bool { return n.Kind == ir.NodeKindUnknown && len(n.Children) == 0 }

func isLeafText(n *ir.IRNode, text string) bool { return isLeafToken(n) && n.Text == text }
