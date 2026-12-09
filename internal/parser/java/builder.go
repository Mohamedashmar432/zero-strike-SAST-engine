//go:build cgo

package java

import (
	"context"
	"fmt"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/google/uuid"
	sitter "github.com/smacker/go-tree-sitter"
)

// IRBuilder converts a Java tree-sitter CST into an ir.IRFile.
type IRBuilder struct{}

// NewIRBuilder creates a new IRBuilder.
func NewIRBuilder() *IRBuilder { return &IRBuilder{} }

// Build parses source and walks the resulting CST to produce an IRFile.
func (b *IRBuilder) Build(path string, source []byte) (*ir.IRFile, []ir.BuildWarning, error) {
	p := New()
	result, err := p.Parse(context.Background(), source)
	if err != nil {
		return nil, nil, fmt.Errorf("java builder: %w", err)
	}
	// buildNode walks *sitter.Node pointers into the tree's C memory. Without
	// this, result is unreachable once RootNode is loaded and the GC finalizer
	// (ts_tree_delete) can free the CST mid-walk — a use-after-free that
	// silently drops random findings. Also frees promptly, not at GC time.
	defer result.Tree.Close()
	var warnings []ir.BuildWarning
	root := b.buildNode(result.RootNode, source, nil, path, &warnings)
	return &ir.IRFile{
		Language: core.LangJava,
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
	// method_invocation and object_creation_expression carry their callee
	// (object+method, or constructor type) as separate named fields rather
	// than a nested selector/member-access child the way Go/PHP/C# do — so
	// calleeText()'s "first identifier/attribute child" walk in the engine
	// would otherwise only ever see the receiver ("Cipher"), never the
	// dotted form ("Cipher.getInstance") the rule YAML matches against.
	// ponytail: synthesize the same attribute-chain shape those other
	// languages get for free; revisit only if a future rule needs the
	// object expression itself walked (e.g. a chained call receiver).
	switch node.Type() {
	case "method_invocation":
		return b.buildMethodInvocation(node, source, parent, path, warnings)
	case "object_creation_expression":
		return b.buildObjectCreation(node, source, parent, path, warnings)
	}
	start := node.StartPoint()
	end := node.EndPoint()
	kind := mapKind(node.Type())
	irNode := &ir.IRNode{
		NodeID: uuid.New().String(),
		Kind:   kind,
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
	} else if kind == ir.NodeKindLiteral {
		// Unlike numeric/boolean/null literals, tree-sitter-java's
		// string_literal/character_literal nodes wrap their value in
		// quote-token children ('"' string_fragment '"'), so the
		// ChildCount()==0 leaf check above never fires and Text would
		// otherwise stay empty — silently breaking any filter that reads a
		// literal argument's value (e.g. argument_literal_matches on
		// MessageDigest.getInstance("MD5")). Unquote the raw span instead of
		// only tokens or you lose values that occur inside the same literal.
		irNode.Text = unquoteLiteral(node.Content(source))
	}
	extractAttrs(irNode, node, source)
	irNode.Children = b.buildChildren(node, source, irNode, path, warnings)
	return irNode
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

// buildMethodInvocation builds a call node whose first child is a synthetic
// attribute (object + method name) when the invocation has a receiver
// (Cipher.getInstance(...)), or a plain identifier when it's a bare call
// (getInstance(...)) — see the buildNode comment for why this is synthesized
// rather than inherited from the grammar shape directly.
func (b *IRBuilder) buildMethodInvocation(node *sitter.Node, source []byte, parent *ir.IRNode, path string, warnings *[]ir.BuildWarning) *ir.IRNode {
	loc := nodeLocation(node)
	irNode := &ir.IRNode{
		NodeID:   uuid.New().String(),
		Kind:     ir.NodeKindCall,
		Location: loc,
		Parent:   parent,
		Attrs:    make(map[string]any),
	}
	nameField := node.ChildByFieldName("name")
	nameIdent := &ir.IRNode{
		NodeID:   uuid.New().String(),
		Kind:     ir.NodeKindIdentifier,
		Parent:   irNode,
		Attrs:    make(map[string]any),
		Location: loc,
	}
	if nameField != nil {
		nameIdent.Text = nameField.Content(source)
	}

	// Raw callee text for framework helper seeding (internal/fwdetect).
	calleeSrc := nameIdent.Text
	if objField := node.ChildByFieldName("object"); objField != nil {
		calleeSrc = objField.Content(source) + "." + nameIdent.Text
	}
	if len(calleeSrc) > 120 {
		calleeSrc = calleeSrc[:120]
	}
	irNode.Attrs["callee_src"] = calleeSrc

	var calleeChild *ir.IRNode
	if objField := node.ChildByFieldName("object"); objField != nil {
		objNode := b.buildNode(objField, source, nil, path, warnings)
		attr := &ir.IRNode{
			NodeID:   uuid.New().String(),
			Kind:     ir.NodeKindAttribute,
			Parent:   irNode,
			Attrs:    make(map[string]any),
			Location: loc,
		}
		if objNode != nil {
			objNode.Parent = attr
			attr.Children = append(attr.Children, objNode)
		}
		nameIdent.Parent = attr
		attr.Children = append(attr.Children, nameIdent)
		calleeChild = attr
	} else {
		calleeChild = nameIdent
	}

	args, argCount := b.buildArguments(node.ChildByFieldName("arguments"), source, irNode, path, warnings)
	irNode.Children = append([]*ir.IRNode{calleeChild}, args...)
	irNode.Attrs["argument_count"] = argCount
	return irNode
}

// buildObjectCreation builds a call node for "new Type(...)" whose callee is
// the constructed type name (e.g. "DESKeySpec"), matching how BinaryFormatter
// (C#) and other "flag the risky type itself" rules already key on a bare
// constructor/type name rather than a dotted path.
func (b *IRBuilder) buildObjectCreation(node *sitter.Node, source []byte, parent *ir.IRNode, path string, warnings *[]ir.BuildWarning) *ir.IRNode {
	loc := nodeLocation(node)
	irNode := &ir.IRNode{
		NodeID:   uuid.New().String(),
		Kind:     ir.NodeKindCall,
		Location: loc,
		Parent:   parent,
		Attrs:    make(map[string]any),
	}
	typeIdent := &ir.IRNode{
		NodeID:   uuid.New().String(),
		Kind:     ir.NodeKindIdentifier,
		Text:     typeText(node.ChildByFieldName("type"), source),
		Parent:   irNode,
		Attrs:    make(map[string]any),
		Location: loc,
	}
	args, argCount := b.buildArguments(node.ChildByFieldName("arguments"), source, irNode, path, warnings)
	irNode.Children = append([]*ir.IRNode{typeIdent}, args...)
	irNode.Attrs["argument_count"] = argCount
	return irNode
}

// buildArguments builds an argument_list's children and counts real
// arguments (excluding the "(" "," ")" tokens), matching the
// argument_count convention used by every other language builder.
func (b *IRBuilder) buildArguments(argsNode *sitter.Node, source []byte, parent *ir.IRNode, path string, warnings *[]ir.BuildWarning) ([]*ir.IRNode, int) {
	if argsNode == nil {
		return nil, 0
	}
	var children []*ir.IRNode
	count := 0
	for i := 0; i < int(argsNode.ChildCount()); i++ {
		c := argsNode.Child(i)
		if built := b.buildNode(c, source, parent, path, warnings); built != nil {
			children = append(children, built)
		}
		if t := c.Type(); t != "," && t != "(" && t != ")" {
			count++
		}
	}
	return children, count
}

// typeText returns the constructed type's name, unwrapping a generic_type
// (new ArrayList<String>()) to its base type_identifier.
func typeText(n *sitter.Node, source []byte) string {
	if n == nil {
		return ""
	}
	if n.Type() == "generic_type" {
		if t := childOfType(n, "type_identifier"); t != nil {
			return t.Content(source)
		}
	}
	return n.Content(source)
}

func nodeLocation(node *sitter.Node) core.Location {
	start := node.StartPoint()
	end := node.EndPoint()
	return core.Location{
		StartLine: int(start.Row) + 1,
		StartCol:  int(start.Column),
		EndLine:   int(end.Row) + 1,
		EndCol:    int(end.Column),
	}
}

func mapKind(nodeType string) ir.NodeKind {
	switch nodeType {
	case "program":
		return ir.NodeKindModule
	case "class_declaration", "interface_declaration", "enum_declaration", "record_declaration":
		return ir.NodeKindClass
	case "method_declaration", "constructor_declaration", "lambda_expression":
		return ir.NodeKindFunction
	case "assignment_expression", "variable_declarator":
		return ir.NodeKindAssignment
	case "import_declaration":
		return ir.NodeKindImport
	case "identifier", "type_identifier":
		return ir.NodeKindIdentifier
	case "field_access":
		return ir.NodeKindAttribute
	case "string_literal", "character_literal", "decimal_integer_literal",
		"hex_integer_literal", "octal_integer_literal", "binary_integer_literal",
		"decimal_floating_point_literal", "hex_floating_point_literal",
		"true", "false", "null_literal":
		return ir.NodeKindLiteral
	case "block":
		return ir.NodeKindBlock
	case "return_statement":
		return ir.NodeKindReturn
	case "if_statement":
		return ir.NodeKindIf
	case "for_statement", "enhanced_for_statement":
		return ir.NodeKindFor
	case "while_statement", "do_statement":
		return ir.NodeKindWhile
	case "try_statement", "try_with_resources_statement":
		return ir.NodeKindTry
	case "binary_expression":
		return ir.NodeKindBinaryOp
	default:
		// ponytail: constructs no Sprint-17 rule needs (generics, annotations,
		// switch expressions, ...) fall through to Unknown rather than growing
		// the switch speculatively. Add a case when a rule needs one.
		return ir.NodeKindUnknown
	}
}

func extractAttrs(n *ir.IRNode, node *sitter.Node, source []byte) {
	switch node.Type() {
	case "assignment_expression":
		if lhs := node.ChildByFieldName("left"); lhs != nil {
			n.Attrs["lhs"] = lhs.Content(source)
		}
		if rhs := node.ChildByFieldName("right"); rhs != nil {
			n.Attrs["rhs"] = rhs.Content(source)
		}
		if op := node.ChildByFieldName("operator"); op != nil && op.Content(source) != "=" {
			// Compound assignment (x += y) keeps x's previous value flowing
			// into the result; the taint pass treats it as taint-preserving.
			n.Attrs["augmented"] = true
		}
	case "variable_declarator":
		if name := node.ChildByFieldName("name"); name != nil {
			n.Attrs["lhs"] = name.Content(source)
		}
		if value := node.ChildByFieldName("value"); value != nil {
			n.Attrs["rhs"] = value.Content(source)
		}
	case "class_declaration", "interface_declaration", "enum_declaration", "record_declaration":
		if name := node.ChildByFieldName("name"); name != nil {
			n.Attrs["class_name"] = name.Content(source)
		}
		if attrs := annotationNames(node, source); len(attrs) > 0 {
			n.Attrs["attributes"] = attrs
		}
		setClassFieldFacts(n, node, source)
	case "method_declaration", "constructor_declaration":
		if name := node.ChildByFieldName("name"); name != nil {
			n.Attrs["function_name"] = name.Content(source)
		}
		if params := extractParameters(node, source); len(params) > 0 {
			n.Attrs["parameters"] = params
			setParamFacts(n, node, source)
		}
		if attrs := annotationNames(node, source); len(attrs) > 0 {
			n.Attrs["attributes"] = attrs
		}
	case "return_statement":
		for i := 0; i < int(node.ChildCount()); i++ {
			c := node.Child(i)
			if t := c.Type(); t != "return" && t != ";" {
				n.Attrs["return_expr"] = c.Content(source)
				break
			}
		}
	}
}

// nonStringTypes are the declared parameter types that cannot carry an
// injection payload: a number or flag has no quote, "../" or markup to smuggle.
var nonStringTypes = map[string]bool{
	"int": true, "long": true, "short": true, "byte": true, "float": true, "double": true,
	"boolean": true, "char": true, "Integer": true, "Long": true, "Short": true, "Byte": true,
	"Float": true, "Double": true, "Boolean": true,
}

// extractParameters collects the declared parameter names of a
// method/constructor declaration into a string slice. Parameters of a
// primitive or boxed numeric/boolean type are left out: the taint pass seeds
// every listed name as untrusted, and a long feedbackId concatenated into a
// query is not an injection.
func extractParameters(node *sitter.Node, source []byte) []string {
	var out []string
	walkParams(node, source, func(name, _, _ string) { out = append(out, name) })
	return out
}

// walkParams visits each listed parameter (numeric and boolean ones skipped,
// see extractParameters) with its name, declared type and the names of its
// annotations joined by commas (@RequestParam String q -> q, String,
// RequestParam).
func walkParams(node *sitter.Node, source []byte, fn func(name, typ, attrs string)) {
	params := node.ChildByFieldName("parameters")
	if params == nil {
		return
	}
	for i := 0; i < int(params.ChildCount()); i++ {
		p := params.Child(i)
		if p.Type() != "formal_parameter" && p.Type() != "spread_parameter" {
			continue
		}
		typ := ""
		if t := p.ChildByFieldName("type"); t != nil {
			typ = t.Content(source)
			if nonStringTypes[typ] {
				continue
			}
		}
		if name := p.ChildByFieldName("name"); name != nil {
			fn(name.Content(source), typ, strings.Join(annotationNames(p, source), ","))
		}
	}
}

// setParamFacts records each parameter's declared type and annotations as
// index-aligned slices next to Attrs["parameters"], for the framework
// entry-point profiles (@RequestParam String q, an injected Model).
func setParamFacts(n *ir.IRNode, node *sitter.Node, source []byte) {
	var types, attrs []string
	walkParams(node, source, func(_, typ, a string) {
		types = append(types, typ)
		attrs = append(attrs, a)
	})
	if len(types) > 0 {
		n.Attrs["param_types"] = types
		n.Attrs["param_attrs"] = attrs
		setParamAttrArgs(n, node, source)
	}
}

// annotationNames returns the simple names of the annotations in node's
// modifiers (@RestController, @GetMapping("/x"), @org.x.Foo -> RestController,
// GetMapping, Foo).
func annotationNames(node *sitter.Node, source []byte) []string {
	mods := childOfType(node, "modifiers")
	if mods == nil {
		return nil
	}
	var out []string
	for i := 0; i < int(mods.ChildCount()); i++ {
		c := mods.Child(i)
		if c.Type() != "marker_annotation" && c.Type() != "annotation" {
			continue
		}
		if name := c.ChildByFieldName("name"); name != nil {
			t := name.Content(source)
			if j := strings.LastIndexByte(t, '.'); j >= 0 {
				t = t[j+1:]
			}
			out = append(out, t)
		}
	}
	return out
}

// unquoteLiteral strips one layer of matching outer quote characters (" or ')
// from a literal's raw source text, so filters like argument_literal_matches
// match the literal's actual value (e.g. MD5) rather than its quoted source
// form (e.g. "MD5"). Text blocks (triple-quoted) aren't unwrapped correctly by
// this — no current rule needs one — and anything not quote-delimited (a bare
// numeric/boolean/null token) passes through unchanged.
func unquoteLiteral(raw string) string {
	if len(raw) >= 2 {
		first, last := raw[0], raw[len(raw)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return raw[1 : len(raw)-1]
		}
	}
	return raw
}

// childOfType returns the first direct child with the given node type.
func childOfType(node *sitter.Node, nodeType string) *sitter.Node {
	for i := 0; i < int(node.ChildCount()); i++ {
		if c := node.Child(i); c.Type() == nodeType {
			return c
		}
	}
	return nil
}
