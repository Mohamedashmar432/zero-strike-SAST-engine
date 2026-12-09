//go:build cgo

package typescript

import (
	"context"
	"fmt"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/google/uuid"
	sitter "github.com/smacker/go-tree-sitter"
)

// IRBuilder converts a TypeScript tree-sitter CST into an ir.IRFile.
// TypeScript is a superset of JavaScript — the same node types appear, plus
// TS-specific nodes (interface_declaration, type_alias_declaration, decorator,
// type_annotation, etc.) which map to NodeKindUnknown until taint analysis lands.
type IRBuilder struct{}

// NewIRBuilder creates a new IRBuilder.
func NewIRBuilder() *IRBuilder { return &IRBuilder{} }

// Build parses source and walks the resulting CST to produce an IRFile.
func (b *IRBuilder) Build(path string, source []byte) (*ir.IRFile, []ir.BuildWarning, error) {
	p := New()
	result, err := p.Parse(context.Background(), source)
	if err != nil {
		return nil, nil, fmt.Errorf("ts builder: %w", err)
	}
	// buildNode walks *sitter.Node pointers into the tree's C memory. Without
	// this, result is unreachable once RootNode is loaded and the GC finalizer
	// (ts_tree_delete) can free the CST mid-walk — a use-after-free that
	// silently drops random findings. Also frees promptly, not at GC time.
	defer result.Tree.Close()
	var warnings []ir.BuildWarning
	root := b.buildNode(result.RootNode, source, nil, path, &warnings)
	return &ir.IRFile{
		Language: core.LangTypeScript,
		Path:     path,
		Root:     root,
	}, warnings, nil
}

func (b *IRBuilder) buildNode(node *sitter.Node, source []byte, parent *ir.IRNode, path string, warnings *[]ir.BuildWarning) *ir.IRNode {
	if node == nil {
		return nil
	}
	if node.IsError() || node.Type() == "ERROR" {
		start := node.StartPoint()
		*warnings = append(*warnings, ir.BuildWarning{
			File:    path,
			Message: fmt.Sprintf("syntax error at %s:%d — subtree skipped", path, int(start.Row)+1),
			Line:    int(start.Row) + 1,
		})
		return nil
	}
	start := node.StartPoint()
	end := node.EndPoint()
	irNode := &ir.IRNode{
		NodeID: uuid.New().String(),
		Kind:   mapKind(node.Type()),
		Location: core.Location{
			StartLine: int(start.Row) + 1,
			StartCol:  int(start.Column),
			EndLine:   int(end.Row) + 1,
			EndCol:    int(end.Column),
		},
		Parent: parent,
		Attrs:  make(map[string]any),
	}
	if node.ChildCount() == 0 {
		irNode.Text = node.Content(source)
	} else if irNode.Kind == ir.NodeKindLiteral {
		// tree-sitter-typescript's string/template_string nodes wrap their
		// value in quote-token children ('"'/"'"/"`" + string_fragment +
		// matching quote), so the ChildCount()==0 leaf check above never
		// fires and Text would otherwise stay empty — silently breaking any
		// filter that reads a literal argument's value (e.g.
		// argument_literal_matches on crypto.createHash('md5')). Same fix as
		// javascript.IRBuilder.buildNode — TS shares the grammar family.
		irNode.Text = unquoteLiteral(node.Content(source))
	}
	extractAttrs(irNode, node, source)
	irNode.Children = b.buildChildren(node, source, irNode, path, warnings)
	return irNode
}

// unquoteLiteral strips one layer of matching outer quote characters
// ("/'/`) from a literal's raw source text, so filters like
// argument_literal_matches match the literal's actual value (e.g. md5)
// rather than its quoted source form (e.g. 'md5'). Anything not
// quote-delimited (a bare number/true/false/null/undefined token) passes
// through unchanged.
func unquoteLiteral(raw string) string {
	if len(raw) >= 2 {
		first, last := raw[0], raw[len(raw)-1]
		if first == last && (first == '"' || first == '\'' || first == '`') {
			return raw[1 : len(raw)-1]
		}
	}
	return raw
}

func (b *IRBuilder) buildChildren(node *sitter.Node, source []byte, parent *ir.IRNode, path string, warnings *[]ir.BuildWarning) []*ir.IRNode {
	count := int(node.ChildCount())
	children := make([]*ir.IRNode, 0, count)
	for i := 0; i < count; i++ {
		child := b.buildNode(node.Child(i), source, parent, path, warnings)
		if child != nil {
			children = append(children, child)
		}
	}
	return children
}

func mapKind(nodeType string) ir.NodeKind {
	switch nodeType {
	// ── Shared with JavaScript ─────────────────────────────────────────────
	case "program":
		return ir.NodeKindModule
	case "function_declaration", "function_expression", "arrow_function",
		"method_definition", "function_signature":
		return ir.NodeKindFunction
	case "class_declaration", "class_expression":
		return ir.NodeKindClass
	case "call_expression", "new_expression":
		return ir.NodeKindCall
	case "assignment_expression", "augmented_assignment_expression", "variable_declarator":
		return ir.NodeKindAssignment
	case "import_statement", "import_declaration":
		return ir.NodeKindImport
	case "string", "template_string", "number", "true", "false", "null", "undefined":
		return ir.NodeKindLiteral
	case "identifier", "property_identifier", "shorthand_property_identifier":
		return ir.NodeKindIdentifier
	case "statement_block":
		return ir.NodeKindBlock
	case "return_statement":
		return ir.NodeKindReturn
	case "if_statement":
		return ir.NodeKindIf
	case "for_statement", "for_in_statement":
		return ir.NodeKindFor
	case "while_statement":
		return ir.NodeKindWhile
	case "try_statement":
		return ir.NodeKindTry
	case "member_expression", "subscript_expression":
		return ir.NodeKindAttribute
	case "binary_expression", "logical_expression":
		return ir.NodeKindBinaryOp
	case "pair":
		return ir.NodeKindKeywordArg
	// ── TypeScript-specific (no IR kind yet — pass through as Unknown) ─────
	case "interface_declaration", "type_alias_declaration",
		"type_annotation", "type_parameters", "type_arguments",
		"as_expression", "non_null_expression",
		"decorator", "accessibility_modifier",
		"enum_declaration", "namespace_declaration",
		"ambient_declaration":
		return ir.NodeKindUnknown
	default:
		return ir.NodeKindUnknown
	}
}

func extractAttrs(n *ir.IRNode, node *sitter.Node, source []byte) {
	extractAttrsP2(n, node, source)
	switch node.Type() {
	case "call_expression", "new_expression":
		for i := 0; i < int(node.ChildCount()); i++ {
			child := node.Child(i)
			if child.Type() == "arguments" {
				argCount := 0
				for j := 0; j < int(child.ChildCount()); j++ {
					t := child.Child(j).Type()
					if t != "," && t != "(" && t != ")" {
						argCount++
					}
				}
				n.Attrs["argument_count"] = argCount
				break
			}
		}
		// Raw callee text (fastify.get) for framework entry-point detection
		// (internal/fwdetect): the IR keeps no source text on inner nodes.
		if fn := node.ChildByFieldName("function"); fn != nil && node.Type() == "call_expression" {
			n.Attrs["callee_src"] = calleeSrc(fn.Content(source))
		}
	case "function_declaration", "function_expression", "arrow_function", "method_definition":
		if params := extractParameters(node, source); len(params) > 0 {
			n.Attrs["parameters"] = params
			setParamFacts(n, node, source)
		}
		if node.Type() == "method_definition" {
			if name := node.ChildByFieldName("name"); name != nil {
				n.Attrs["method_name"] = name.Content(source)
			}
			if decs := decoratorNames(node, source); len(decs) > 0 {
				n.Attrs["attributes"] = decs
			}
		}
		// See the JavaScript builder: error-carrying callback parameter,
		// catch binding and property-name marker for the engine's
		// argument_references_error_binding filter.
		if eb := errorCallbackParam(node, source); eb != "" {
			n.Attrs["error_param"] = eb
		}
	case "class_declaration":
		if name := node.ChildByFieldName("name"); name != nil {
			n.Attrs["class_name"] = name.Content(source)
		}
		if decs := decoratorNames(node, source); len(decs) > 0 {
			n.Attrs["attributes"] = decs
		}
	case "catch_clause":
		if eb := catchBinding(node, source); eb != "" {
			n.Attrs["error_binding"] = eb
		}
	case "property_identifier":
		n.Attrs["prop"] = true
	case "return_statement":
		// Capture the returned expression's text for the taint
		// function-summary pass (see internal/analyzer/taint).
		for i := 0; i < int(node.ChildCount()); i++ {
			c := node.Child(i)
			if t := c.Type(); t != "return" && t != ";" {
				n.Attrs["return_expr"] = c.Content(source)
				break
			}
		}
	case "assignment_expression", "augmented_assignment_expression":
		if lhs := node.ChildByFieldName("left"); lhs != nil {
			n.Attrs["lhs"] = lhs.Content(source)
		}
		if rhs := node.ChildByFieldName("right"); rhs != nil {
			n.Attrs["rhs"] = rhs.Content(source)
		}
		if node.Type() == "augmented_assignment_expression" {
			// x += y keeps x's previous value flowing into the result;
			// the taint pass treats it as taint-preserving.
			n.Attrs["augmented"] = true
		}
	case "variable_declarator":
		// const/let/var x = ... — a declaration with an initializer, distinct
		// from assignment_expression (plain reassignment) in this grammar.
		if name := node.ChildByFieldName("name"); name != nil {
			n.Attrs["lhs"] = name.Content(source)
		}
		if value := node.ChildByFieldName("value"); value != nil {
			n.Attrs["rhs"] = value.Content(source)
		}
	case "pair":
		// lhs/rhs mirror kwarg_name/kwarg_value so assignment-style
		// lhs_identifier/rhs_literal rules can match object entries such as
		// { password: 'letmein' }. lhs drops the quotes of a string key.
		if key := node.ChildByFieldName("key"); key != nil {
			n.Attrs["kwarg_name"] = key.Content(source)
			n.Attrs["lhs"] = unquoteLiteral(key.Content(source))
		}
		if value := node.ChildByFieldName("value"); value != nil {
			n.Attrs["kwarg_value"] = value.Content(source)
			n.Attrs["rhs"] = value.Content(source)
		}
	case "binary_expression":
		setEqualityAttrs(n, node, source)
	case "try_statement":
		var handlers []ir.ExceptHandler
		for i := 0; i < int(node.ChildCount()); i++ {
			child := node.Child(i)
			if child.Type() == "catch_clause" {
				body := child.ChildByFieldName("body")
				handlers = append(handlers, ir.ExceptHandler{IsEmptyBody: isEmptyBlockBody(body), HasComment: hasCommentChild(body)})
			}
		}
		if len(handlers) > 0 {
			n.Attrs["except_handlers"] = handlers
		}
	}
}

// extractParameters collects the declared parameter names of a function-like
// node into a string slice. The TypeScript grammar wraps each parameter in a
// required_parameter/optional_parameter node with a "pattern" field; plain
// identifiers and JS-style defaulted/rest parameters are handled as well.
// Destructuring patterns are skipped.
func extractParameters(node *sitter.Node, source []byte) []string {
	var out []string
	walkParams(node, source, func(name, _, _ string) { out = append(out, name) })
	return out
}

// walkParams visits every listed parameter with its name, declared type
// (": string" -> string) and the names of its decorators joined by commas
// (@Body() dto: CreateDto -> dto, CreateDto, Body).
func walkParams(node *sitter.Node, source []byte, fn func(name, typ, attrs string)) {
	params := node.ChildByFieldName("parameters")
	if params == nil {
		// Single-parameter arrow function: x => ...
		if p := node.ChildByFieldName("parameter"); p != nil && p.Type() == "identifier" {
			fn(p.Content(source), "", "")
		}
		return
	}
	typeOf := func(p *sitter.Node) string {
		if t := p.ChildByFieldName("type"); t != nil {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(t.Content(source)), ":"))
		}
		return ""
	}
	for i := 0; i < int(params.ChildCount()); i++ {
		p := params.Child(i)
		switch p.Type() {
		case "identifier":
			fn(p.Content(source), "", "")
		case "required_parameter", "optional_parameter":
			attrs := strings.Join(decoratorNames(p, source), ",")
			if pat := p.ChildByFieldName("pattern"); pat != nil && pat.Type() == "identifier" {
				fn(pat.Content(source), typeOf(p), attrs)
				continue
			}
			for j := 0; j < int(p.ChildCount()); j++ {
				if c := p.Child(j); c.Type() == "identifier" {
					fn(c.Content(source), typeOf(p), attrs)
					break
				}
			}
		case "assignment_pattern":
			if left := p.ChildByFieldName("left"); left != nil && left.Type() == "identifier" {
				fn(left.Content(source), "", "")
			}
		case "rest_pattern":
			for j := 0; j < int(p.ChildCount()); j++ {
				if c := p.Child(j); c.Type() == "identifier" {
					fn(c.Content(source), "", "")
					break
				}
			}
		}
	}
}

// setParamFacts records each parameter's type and decorators as index-aligned
// slices next to Attrs["parameters"], for the framework profiles (NestJS
// @Body()/@Query() binding).
func setParamFacts(n *ir.IRNode, node *sitter.Node, source []byte) {
	var types, attrs []string
	walkParams(node, source, func(_, typ, a string) {
		types = append(types, typ)
		attrs = append(attrs, a)
	})
	if len(types) > 0 {
		n.Attrs["param_types"] = types
		n.Attrs["param_attrs"] = attrs
	}
}

// decoratorNames returns the names of the decorators among node's direct
// children (@Get('x'), @Controller -> Get, Controller; @a.b() -> b).
func decoratorNames(node *sitter.Node, source []byte) []string {
	var out []string
	for i := 0; i < int(node.ChildCount()); i++ {
		c := node.Child(i)
		if c.Type() != "decorator" {
			continue
		}
		var name string
		for j := 0; j < int(c.ChildCount()); j++ {
			d := c.Child(j)
			switch d.Type() {
			case "identifier":
				name = d.Content(source)
			case "member_expression":
				name = d.Content(source)
			case "call_expression":
				if f := d.ChildByFieldName("function"); f != nil {
					name = f.Content(source)
				}
			}
		}
		if k := strings.LastIndexByte(name, '.'); k >= 0 {
			name = name[k+1:]
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// equalityOps are the operators whose operands setEqualityAttrs records.
var equalityOps = map[string]bool{"==": true, "===": true, "!=": true, "!==": true}

// setEqualityAttrs records lhs/rhs/operator on an equality binary_expression
// (a === b, a != b) so lhs_identifier/rhs_literal rules can match a
// credential compared to a literal. Operands are normalised so a string
// literal sits on the rhs ('admin' === pw becomes lhs=pw, rhs='admin').
// Other operators get no attrs and so never match those rules.
func setEqualityAttrs(n *ir.IRNode, node *sitter.Node, source []byte) {
	op := node.ChildByFieldName("operator")
	left, right := node.ChildByFieldName("left"), node.ChildByFieldName("right")
	if op == nil || left == nil || right == nil || !equalityOps[op.Type()] {
		return
	}
	isStr := func(x *sitter.Node) bool { return x.Type() == "string" || x.Type() == "template_string" }
	if isStr(left) && !isStr(right) {
		left, right = right, left
	}
	n.Attrs["lhs"] = left.Content(source)
	n.Attrs["rhs"] = right.Content(source)
	n.Attrs["operator"] = op.Type()
}

// hasCommentChild reports whether a statement_block (catch body) holds a
// comment among its direct children.
func hasCommentChild(body *sitter.Node) bool {
	if body == nil {
		return false
	}
	for i := 0; i < int(body.ChildCount()); i++ {
		if body.Child(i).Type() == "comment" {
			return true
		}
	}
	return false
}

// isEmptyBlockBody reports whether a statement_block (catch body) contains no
// real statements — only braces and/or comments.
func isEmptyBlockBody(body *sitter.Node) bool {
	if body == nil {
		return false
	}
	for i := 0; i < int(body.ChildCount()); i++ {
		switch body.Child(i).Type() {
		case "{", "}", "comment":
			continue
		default:
			return false
		}
	}
	return true
}

// calleeSrc caps the raw callee text kept on call nodes: a chained call's
// "function" span can run to the whole statement, and only the head of it
// (receiver.method) is ever matched.
func calleeSrc(s string) string {
	if len(s) > 120 {
		return s[:120]
	}
	return s
}
