//go:build cgo

package java

import (
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	sitter "github.com/smacker/go-tree-sitter"
)

// Phase 3 (WP7a) attributes: annotation arguments and field annotations, the
// IR facts bean-validation guards (WP7b) read.
//
//	param_attr_args  index-aligned with param_attrs; per parameter, the
//	                 annotations that carry arguments as Name(argtext), joined
//	                 by ";;" ("" when none).
//	field_attrs      class_def; one "field|Annotation" or
//	                 "field|Annotation(argtext)" per field annotation.
//	field_getters    class_def; "getUsername|username" per accessor.

const attrArgSep = ";;"

// annotationTexts returns one entry per annotation in node's modifiers:
// Name, or Name(argtext) when the annotation has arguments.
func annotationTexts(node *sitter.Node, source []byte) []string {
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
		nameNode := c.ChildByFieldName("name")
		if nameNode == nil {
			continue
		}
		name := nameNode.Content(source)
		if j := strings.LastIndexByte(name, '.'); j >= 0 {
			name = name[j+1:]
		}
		if args := c.ChildByFieldName("arguments"); args != nil {
			if t := argText(args, source); t != "" {
				name += "(" + t + ")"
			}
		}
		out = append(out, name)
	}
	return out
}

// argText returns the raw argument text without the outer parentheses, with
// every string literal's escapes undone once (\\ -> \, \" -> ").
func argText(args *sitter.Node, source []byte) string {
	start, end := int(args.StartByte()), int(args.EndByte())
	var b strings.Builder
	pos := start
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if n.Type() == "string_literal" {
			b.Write(source[pos:int(n.StartByte())])
			b.WriteString(unescapeOnce(n.Content(source)))
			pos = int(n.EndByte())
			return
		}
		for i := 0; i < int(n.ChildCount()); i++ {
			walk(n.Child(i))
		}
	}
	walk(args)
	b.Write(source[pos:end])
	t := strings.TrimSpace(b.String())
	t = strings.TrimPrefix(t, "(")
	t = strings.TrimSuffix(t, ")")
	return strings.TrimSpace(t)
}

func unescapeOnce(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '"') {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// setParamAttrArgs records Attrs["param_attr_args"], aligned with param_attrs.
func setParamAttrArgs(n *ir.IRNode, node *sitter.Node, source []byte) {
	params := node.ChildByFieldName("parameters")
	if params == nil {
		return
	}
	var out []string
	any := false
	for i := 0; i < int(params.ChildCount()); i++ {
		p := params.Child(i)
		if p.Type() != "formal_parameter" && p.Type() != "spread_parameter" {
			continue
		}
		if t := p.ChildByFieldName("type"); t != nil && nonStringTypes[t.Content(source)] {
			continue
		}
		if p.ChildByFieldName("name") == nil {
			continue
		}
		var withArgs []string
		for _, a := range annotationTexts(p, source) {
			if strings.Contains(a, "(") {
				withArgs = append(withArgs, a)
			}
		}
		if len(withArgs) > 0 {
			any = true
		}
		out = append(out, strings.Join(withArgs, attrArgSep))
	}
	if any {
		n.Attrs["param_attr_args"] = out
	}
}

// setClassFieldFacts records field_attrs and field_getters on a class node.
func setClassFieldFacts(n *ir.IRNode, node *sitter.Node, source []byte) {
	body := node.ChildByFieldName("body")
	if body == nil {
		return
	}
	classAnns := annotationNames(node, source)
	lombokClass := hasAny(classAnns, "Getter", "Data", "Value")
	var fieldAttrs, getters []string
	fields := map[string]bool{}
	type fieldInfo struct {
		name    string
		boolean bool
		lombok  bool
	}
	var infos []fieldInfo
	for i := 0; i < int(body.ChildCount()); i++ {
		m := body.Child(i)
		if m.Type() != "field_declaration" {
			continue
		}
		static := false
		if mods := childOfType(m, "modifiers"); mods != nil {
			static = strings.Contains(mods.Content(source), "static")
		}
		anns := annotationTexts(m, source)
		typ := ""
		if t := m.ChildByFieldName("type"); t != nil {
			typ = t.Content(source)
		}
		lombokField := hasAny(annotationNames(m, source), "Getter")
		for j := 0; j < int(m.ChildCount()); j++ {
			d := m.Child(j)
			if d.Type() != "variable_declarator" {
				continue
			}
			nm := d.ChildByFieldName("name")
			if nm == nil {
				continue
			}
			name := nm.Content(source)
			fields[name] = true
			for _, a := range anns {
				fieldAttrs = append(fieldAttrs, name+"|"+a)
			}
			if !static {
				infos = append(infos, fieldInfo{name, typ == "boolean" || typ == "Boolean", lombokField || lombokClass})
			}
		}
	}
	for i := 0; i < int(body.ChildCount()); i++ {
		m := body.Child(i)
		if m.Type() != "method_declaration" {
			continue
		}
		if g, f := simpleGetter(m, source, fields); g != "" {
			getters = append(getters, g+"|"+f)
		}
	}
	have := map[string]bool{}
	for _, g := range getters {
		have[g] = true
	}
	for _, f := range infos {
		if !f.lombok || f.name == "" {
			continue
		}
		cap := strings.ToUpper(f.name[:1]) + f.name[1:]
		cands := []string{"get" + cap}
		if f.boolean {
			cands = append(cands, "is"+cap)
		}
		for _, c := range cands {
			if e := c + "|" + f.name; !have[e] {
				getters = append(getters, e)
				have[e] = true
			}
		}
	}
	if len(fieldAttrs) > 0 {
		n.Attrs["field_attrs"] = fieldAttrs
	}
	if len(getters) > 0 {
		n.Attrs["field_getters"] = getters
	}
}

// simpleGetter matches a no-argument method whose body is only
// "return this.f;" or "return f;" with f a field of the class.
func simpleGetter(m *sitter.Node, source []byte, fields map[string]bool) (method, field string) {
	if p := m.ChildByFieldName("parameters"); p == nil || p.NamedChildCount() != 0 {
		return "", ""
	}
	body := m.ChildByFieldName("body")
	nm := m.ChildByFieldName("name")
	if body == nil || nm == nil || body.NamedChildCount() != 1 {
		return "", ""
	}
	ret := body.NamedChild(0)
	if ret.Type() != "return_statement" || ret.NamedChildCount() != 1 {
		return "", ""
	}
	e := strings.TrimSpace(ret.NamedChild(0).Content(source))
	e = strings.TrimPrefix(e, "this.")
	if !fields[e] {
		return "", ""
	}
	return nm.Content(source), e
}

func hasAny(list []string, names ...string) bool {
	for _, a := range list {
		for _, n := range names {
			if a == n {
				return true
			}
		}
	}
	return false
}
