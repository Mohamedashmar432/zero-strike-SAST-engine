//go:build cgo

package typescript

import (
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	sitter "github.com/smacker/go-tree-sitter"
)

// Phase 2 (WP2b) IR attributes: import_kind/import_bindings, exports,
// class_name/bases/implements/field_types, method modifiers, and
// function_name/assigned_to for functions bound to a declarator or member.
// All additive; no pre-existing attribute changes meaning. The TypeScript
// builder carries an identical copy (the two grammars share node names).

func txt(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	return n.Content(src)
}

func strLit(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	return unquoteLiteral(n.Content(src))
}

func sameNode(a, b *sitter.Node) bool {
	return a != nil && b != nil && a.StartByte() == b.StartByte() && a.EndByte() == b.EndByte() && a.Type() == b.Type()
}

func hasChildType(n *sitter.Node, t string) bool {
	for i := 0; i < int(n.ChildCount()); i++ {
		if n.Child(i).Type() == t {
			return true
		}
	}
	return false
}

func extractAttrsP2(n *ir.IRNode, node *sitter.Node, source []byte) {
	paramModifiers(n, node, source)
	switch node.Type() {
	case "program":
		if ex := collectExports(node, source); len(ex) > 0 {
			n.Attrs["exports"] = ex
		}
	case "import_statement":
		esImport(n, node, source)
	case "variable_declarator":
		requireBindings(n, node.ChildByFieldName("name"), node.ChildByFieldName("value"), source)
	case "assignment_expression":
		requireBindings(n, node.ChildByFieldName("left"), node.ChildByFieldName("right"), source)
	case "class_declaration", "abstract_class_declaration", "class_expression", "class":
		classAttrs(n, node, source)
	case "method_definition":
		if hasChildType(node, "static") {
			n.Attrs["modifiers"] = []string{"static"}
		}
	}
	switch node.Type() {
	case "function_declaration", "function_expression", "arrow_function", "generator_function", "generator_function_declaration":
		if name, assigned := assignedFunctionName(node, source); name != "" {
			n.Attrs["function_name"] = name
			if assigned != "" {
				n.Attrs["assigned_to"] = assigned
			}
		}
	}
}

// ---- imports ----

func esImport(n *ir.IRNode, node *sitter.Node, source []byte) {
	n.Attrs["import_kind"] = "es"
	s := strLit(node.ChildByFieldName("source"), source)
	var out []string
	for i := 0; i < int(node.ChildCount()); i++ {
		c := node.Child(i)
		if c.Type() != "import_clause" {
			continue
		}
		for j := 0; j < int(c.ChildCount()); j++ {
			cc := c.Child(j)
			switch cc.Type() {
			case "identifier":
				out = append(out, txt(cc, source)+"|default|"+s)
			case "namespace_import":
				for k := 0; k < int(cc.ChildCount()); k++ {
					if id := cc.Child(k); id.Type() == "identifier" {
						out = append(out, txt(id, source)+"|*|"+s)
					}
				}
			case "named_imports":
				for k := 0; k < int(cc.ChildCount()); k++ {
					sp := cc.Child(k)
					if sp.Type() != "import_specifier" {
						continue
					}
					name := txt(sp.ChildByFieldName("name"), source)
					local := name
					if a := sp.ChildByFieldName("alias"); a != nil {
						local = txt(a, source)
					}
					out = append(out, local+"|"+name+"|"+s)
				}
			}
		}
	}
	if len(out) > 0 {
		n.Attrs["import_bindings"] = out
	}
}

// requireCall recognises require('lit') and require('lit').prop.
func requireCall(v *sitter.Node, source []byte) (src, prop string, ok bool) {
	if v == nil {
		return "", "", false
	}
	switch v.Type() {
	case "call_expression":
		fn := v.ChildByFieldName("function")
		if fn == nil || fn.Type() != "identifier" || txt(fn, source) != "require" {
			return "", "", false
		}
		args := v.ChildByFieldName("arguments")
		if args == nil {
			return "", "", false
		}
		for i := 0; i < int(args.ChildCount()); i++ {
			if a := args.Child(i); a.Type() == "string" {
				return strLit(a, source), "", true
			}
			if t := args.Child(i).Type(); t != "(" && t != ")" && t != "," {
				return "", "", false
			}
		}
		return "", "", false
	case "member_expression":
		obj := v.ChildByFieldName("object")
		p := v.ChildByFieldName("property")
		if obj == nil || p == nil {
			return "", "", false
		}
		s, inner, ok := requireCall(obj, source)
		if !ok || inner != "" {
			return "", "", false
		}
		return s, txt(p, source), true
	}
	return "", "", false
}

func requireBindings(n *ir.IRNode, lhs, val *sitter.Node, source []byte) {
	if lhs == nil || val == nil {
		return
	}
	s, prop, ok := requireCall(val, source)
	if !ok {
		return
	}
	var out []string
	switch lhs.Type() {
	case "identifier":
		out = append(out, txt(lhs, source)+"|"+prop+"|"+s)
	case "object_pattern":
		if prop != "" {
			return
		}
		for i := 0; i < int(lhs.ChildCount()); i++ {
			c := lhs.Child(i)
			switch c.Type() {
			case "shorthand_property_identifier_pattern":
				a := txt(c, source)
				out = append(out, a+"|"+a+"|"+s)
			case "object_assignment_pattern":
				if l := c.ChildByFieldName("left"); l != nil {
					a := txt(l, source)
					out = append(out, a+"|"+a+"|"+s)
				}
			case "pair_pattern":
				key := strLit(c.ChildByFieldName("key"), source)
				v := c.ChildByFieldName("value")
				if v != nil && v.Type() == "assignment_pattern" {
					v = v.ChildByFieldName("left")
				}
				if v != nil && v.Type() == "identifier" && key != "" {
					out = append(out, txt(v, source)+"|"+key+"|"+s)
				}
			}
		}
	}
	if len(out) > 0 {
		n.Attrs["import_kind"] = "require"
		n.Attrs["import_bindings"] = out
	}
}

// ---- exports ----

// exportsMember returns X for "exports.X" / "module.exports.X".
func exportsMember(lhs string) (string, bool) {
	for _, p := range []string{"module.exports.", "exports."} {
		if strings.HasPrefix(lhs, p) {
			r := lhs[len(p):]
			if r != "" && !strings.ContainsAny(r, ".[( ") {
				return r, true
			}
		}
	}
	return "", false
}

func collectExports(root *sitter.Node, source []byte) []string {
	var out []string
	for i := 0; i < int(root.ChildCount()); i++ {
		c := root.Child(i)
		switch c.Type() {
		case "export_statement":
			out = append(out, exportStatement(c, source)...)
		case "expression_statement":
			for j := 0; j < int(c.ChildCount()); j++ {
				if a := c.Child(j); a.Type() == "assignment_expression" {
					out = append(out, assignExports(a, source)...)
				}
			}
		}
	}
	return out
}

func exportStatement(c *sitter.Node, source []byte) []string {
	var out []string
	from := strLit(c.ChildByFieldName("source"), source)
	decl := c.ChildByFieldName("declaration")
	val := c.ChildByFieldName("value")
	if hasChildType(c, "default") {
		switch {
		case decl != nil:
			name := txt(decl.ChildByFieldName("name"), source)
			if name == "" {
				name = "<default>"
			}
			out = append(out, "default|"+name+"|")
		case val != nil && val.Type() == "identifier":
			out = append(out, "default|"+txt(val, source)+"|")
		default:
			out = append(out, "default|<default>|")
		}
		return out
	}
	if decl != nil {
		switch decl.Type() {
		case "lexical_declaration", "variable_declaration":
			for i := 0; i < int(decl.ChildCount()); i++ {
				if d := decl.Child(i); d.Type() == "variable_declarator" {
					if nm := d.ChildByFieldName("name"); nm != nil && nm.Type() == "identifier" {
						out = append(out, txt(nm, source)+"|"+txt(nm, source)+"|")
					}
				}
			}
		default:
			if nm := txt(decl.ChildByFieldName("name"), source); nm != "" && decl.Type() != "interface_declaration" && decl.Type() != "type_alias_declaration" {
				out = append(out, nm+"|"+nm+"|")
			}
		}
		return out
	}
	for i := 0; i < int(c.ChildCount()); i++ {
		ch := c.Child(i)
		switch ch.Type() {
		case "*":
			out = append(out, "*|*|"+from)
		case "namespace_export":
			for k := 0; k < int(ch.ChildCount()); k++ {
				if id := ch.Child(k); id.Type() == "identifier" {
					out = append(out, txt(id, source)+"|*|"+from)
				}
			}
		case "export_clause":
			for k := 0; k < int(ch.ChildCount()); k++ {
				sp := ch.Child(k)
				if sp.Type() != "export_specifier" {
					continue
				}
				name := txt(sp.ChildByFieldName("name"), source)
				pub := name
				if a := sp.ChildByFieldName("alias"); a != nil {
					pub = txt(a, source)
				}
				out = append(out, pub+"|"+name+"|"+from)
			}
		}
	}
	return out
}

func assignExports(a *sitter.Node, source []byte) []string {
	l, r := a.ChildByFieldName("left"), a.ChildByFieldName("right")
	if l == nil || r == nil {
		return nil
	}
	lt := txt(l, source)
	if lt == "module.exports" {
		switch r.Type() {
		case "identifier":
			return []string{"=|" + txt(r, source) + "|"}
		case "object":
			var out []string
			for i := 0; i < int(r.ChildCount()); i++ {
				ch := r.Child(i)
				switch ch.Type() {
				case "shorthand_property_identifier":
					out = append(out, txt(ch, source)+"|"+txt(ch, source)+"|")
				case "pair":
					k := strLit(ch.ChildByFieldName("key"), source)
					v := ch.ChildByFieldName("value")
					local := "<exports." + k + ">"
					if v != nil && v.Type() == "identifier" {
						local = txt(v, source)
					}
					if k != "" {
						out = append(out, k+"|"+local+"|")
					}
				case "method_definition":
					if k := txt(ch.ChildByFieldName("name"), source); k != "" {
						out = append(out, k+"|<exports."+k+">|")
					}
				}
			}
			return out
		default:
			return []string{"=|<default>|"}
		}
	}
	if name, ok := exportsMember(lt); ok {
		local := "<exports." + name + ">"
		if r.Type() == "identifier" {
			local = txt(r, source)
		}
		return []string{name + "|" + local + "|"}
	}
	return nil
}

// ---- function naming ----

// assignedFunctionName names a function bound to a declarator, member or
// default export. Returns "" when nothing applies (legacy behaviour).
func assignedFunctionName(node *sitter.Node, source []byte) (name, assigned string) {
	cur := node
	p := cur.Parent()
	for p != nil && p.Type() == "parenthesized_expression" {
		cur, p = p, p.Parent()
	}
	if p == nil {
		return "", ""
	}
	switch p.Type() {
	case "variable_declarator":
		nm := p.ChildByFieldName("name")
		if nm != nil && nm.Type() == "identifier" && sameNode(p.ChildByFieldName("value"), cur) {
			return txt(nm, source), txt(nm, source)
		}
	case "assignment_expression":
		l := p.ChildByFieldName("left")
		if l == nil || !sameNode(p.ChildByFieldName("right"), cur) {
			return "", ""
		}
		lt := txt(l, source)
		if lt == "module.exports" {
			return "<default>", lt
		}
		if x, ok := exportsMember(lt); ok {
			return "<exports." + x + ">", lt
		}
		switch l.Type() {
		case "identifier":
			return lt, lt
		case "member_expression":
			if pr := l.ChildByFieldName("property"); pr != nil {
				return txt(pr, source), lt
			}
		}
	case "export_statement":
		if hasChildType(p, "default") && node.ChildByFieldName("name") == nil {
			return "<default>", ""
		}
	}
	return "", ""
}

// ---- classes ----

func classAttrs(n *ir.IRNode, node *sitter.Node, source []byte) {
	if _, ok := n.Attrs["class_name"]; !ok {
		if nm := txt(node.ChildByFieldName("name"), source); nm != "" {
			n.Attrs["class_name"] = nm
		} else if p := node.Parent(); p != nil && p.Type() == "export_statement" && hasChildType(p, "default") {
			n.Attrs["class_name"] = "<default>"
		}
	}
	var bases, impls []string
	for i := 0; i < int(node.ChildCount()); i++ {
		h := node.Child(i)
		if h.Type() != "class_heritage" {
			continue
		}
		for j := 0; j < int(h.ChildCount()); j++ {
			hc := h.Child(j)
			switch hc.Type() {
			case "extends":
			case "extends_clause":
				for k := 0; k < int(hc.ChildCount()); k++ {
					e := hc.Child(k)
					if t := e.Type(); t != "extends" && t != "," && t != "type_arguments" {
						bases = append(bases, txt(e, source))
					}
				}
			case "implements_clause":
				for k := 0; k < int(hc.ChildCount()); k++ {
					e := hc.Child(k)
					switch e.Type() {
					case "implements", ",":
					case "generic_type":
						impls = append(impls, txt(e.ChildByFieldName("name"), source))
					default:
						impls = append(impls, txt(e, source))
					}
				}
			default:
				bases = append(bases, txt(hc, source))
			}
		}
	}
	if len(bases) > 0 {
		n.Attrs["bases"] = bases
	}
	if len(impls) > 0 {
		n.Attrs["implements"] = impls
	}
	if body := node.ChildByFieldName("body"); body != nil {
		var fields []string
		for i := 0; i < int(body.ChildCount()); i++ {
			f := body.Child(i)
			if f.Type() != "field_definition" && f.Type() != "public_field_definition" {
				continue
			}
			nm := f.ChildByFieldName("property")
			if nm == nil {
				nm = f.ChildByFieldName("name")
			}
			if nm == nil {
				continue
			}
			typ := ""
			if t := f.ChildByFieldName("type"); t != nil {
				typ = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(txt(t, source)), ":"))
			}
			newCls := ""
			if v := f.ChildByFieldName("value"); v != nil && v.Type() == "new_expression" {
				newCls = txt(v.ChildByFieldName("constructor"), source)
			}
			if typ != "" || newCls != "" {
				fields = append(fields, txt(nm, source)+"|"+typ+"|"+newCls)
			}
		}
		if len(fields) > 0 {
			n.Attrs["field_types"] = fields
		}
	}
}

// paramModifiers records constructor parameter-property modifiers
// ("private readonly"), index-aligned with Attrs["parameters"].
func paramModifiers(n *ir.IRNode, node *sitter.Node, source []byte) {
	if node.Type() != "method_definition" || txt(node.ChildByFieldName("name"), source) != "constructor" {
		return
	}
	params := node.ChildByFieldName("parameters")
	if params == nil {
		return
	}
	var out []string
	hasMods := false
	for i := 0; i < int(params.ChildCount()); i++ {
		p := params.Child(i)
		switch p.Type() {
		case "identifier", "assignment_pattern", "rest_pattern":
			out = append(out, "")
		case "required_parameter", "optional_parameter":
			var mods []string
			hasName := false
			for j := 0; j < int(p.ChildCount()); j++ {
				switch c := p.Child(j); c.Type() {
				case "accessibility_modifier", "override_modifier", "readonly":
					mods = append(mods, txt(c, source))
				case "identifier":
					hasName = true
				}
			}
			if pat := p.ChildByFieldName("pattern"); pat != nil && pat.Type() == "identifier" {
				hasName = true
			}
			if !hasName {
				continue
			}
			m := strings.Join(mods, " ")
			if m != "" {
				hasMods = true
			}
			out = append(out, m)
		}
	}
	if hasMods {
		n.Attrs["param_modifiers"] = out
	}
}
