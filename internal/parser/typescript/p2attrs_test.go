//go:build cgo

package typescript_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/typescript"
)

func p2build(t *testing.T, src string) *ir.IRFile {
	t.Helper()
	f, _, err := typescript.NewIRBuilder().Build("t.ts", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func p2strs(n *ir.IRNode, k string) []string { v, _ := n.Attrs[k].([]string); return v }

func p2find(f *ir.IRFile, pred func(*ir.IRNode) bool) *ir.IRNode {
	var out *ir.IRNode
	ir.Walk(f.Root, func(n *ir.IRNode) bool {
		if out == nil && pred(n) {
			out = n
		}
		return out == nil
	})
	return out
}

func TestP2Imports(t *testing.T) {
	f := p2build(t, "import d, {b as a, c} from 's';\nimport * as ns from 't';\nconst x = require('m');\nconst {p, q: r} = require('n');\nconst y = require('o').z;\n")
	var got [][]string
	ir.Walk(f.Root, func(n *ir.IRNode) bool {
		if k, _ := n.Attrs["import_kind"].(string); k != "" {
			got = append(got, append([]string{k}, p2strs(n, "import_bindings")...))
		}
		return true
	})
	want := [][]string{
		{"es", "d|default|s", "a|b|s", "c|c|s"},
		{"es", "ns|*|t"},
		{"require", "x||m"},
		{"require", "p|p|n", "r|q|n"},
		{"require", "y|z|o"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestP2Exports(t *testing.T) {
	f := p2build(t, "export function f(){}\nexport default class X {}\nexport { a as b } from './x';\nexport * from './y';\nexport const k = 1;\nmodule.exports = { a, b: c };\nexports.e = f;\nmodule.exports.g = function(){};\n")
	got := p2strs(f.Root, "exports")
	want := []string{"f|f|", "default|X|", "b|a|./x", "*|*|./y", "k|k|", "a|a|", "b|c|", "e|f|", "g|<exports.g>|"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	f2 := p2build(t, "module.exports = X;\n")
	if g := p2strs(f2.Root, "exports"); !reflect.DeepEqual(g, []string{"=|X|"}) {
		t.Fatalf("got %v", g)
	}
	f3 := p2build(t, "module.exports = function(){};\n")
	if g := p2strs(f3.Root, "exports"); !reflect.DeepEqual(g, []string{"=|<default>|"}) {
		t.Fatalf("got %v", g)
	}
	f4 := p2build(t, "export default function(){}\n")
	if g := p2strs(f4.Root, "exports"); !reflect.DeepEqual(g, []string{"default|<default>|"}) {
		t.Fatalf("got %v", g)
	}
	fn := p2find(f4, func(n *ir.IRNode) bool { return n.Kind == ir.NodeKindFunction })
	if fn == nil || fn.Attrs["function_name"] != "<default>" {
		t.Fatalf("anonymous default function not named: %v", fn)
	}
	f5 := p2build(t, "exports.a = function(){};\n")
	fn = p2find(f5, func(n *ir.IRNode) bool { return n.Kind == ir.NodeKindFunction })
	if fn == nil || fn.Attrs["function_name"] != "<exports.a>" {
		t.Fatalf("exports.a function not named")
	}
}

func TestP2FunctionNaming(t *testing.T) {
	f := p2build(t, "const h = () => 1;\nthis.byId = function(){};\nUserDAO.prototype.find = function(){};\n")
	var names, assigned []string
	ir.Walk(f.Root, func(n *ir.IRNode) bool {
		if n.Kind == ir.NodeKindFunction {
			names = append(names, n.Attrs["function_name"].(string))
			assigned = append(assigned, n.Attrs["assigned_to"].(string))
		}
		return true
	})
	if !reflect.DeepEqual(names, []string{"h", "byId", "find"}) || !reflect.DeepEqual(assigned, []string{"h", "this.byId", "UserDAO.prototype.find"}) {
		t.Fatalf("names %v assigned %v", names, assigned)
	}
}

func TestP2ClassAndStatic(t *testing.T) {
	f := p2build(t, "class A extends B { static s(){} m(){} }\n")
	c := p2find(f, func(n *ir.IRNode) bool { return n.Kind == ir.NodeKindClass })
	if c.Attrs["class_name"] != "A" || !reflect.DeepEqual(p2strs(c, "bases"), []string{"B"}) {
		t.Fatalf("class attrs %v", c.Attrs)
	}
	var static, plain int
	ir.Walk(f.Root, func(n *ir.IRNode) bool {
		if n.Kind == ir.NodeKindFunction {
			if m := p2strs(n, "modifiers"); len(m) == 1 && m[0] == "static" {
				static++
			} else if m == nil {
				plain++
			}
		}
		return true
	})
	if static != 1 || plain != 1 {
		t.Fatalf("static %d plain %d", static, plain)
	}
}

func TestP2SerializeRoundTrip(t *testing.T) {
	f := p2build(t, "export function f(){}\nimport a from 'b';\n")
	back := ir.RebuildIR(ir.FlattenIR(f), f.Language, f.Path)
	if !reflect.DeepEqual(p2strs(back.Root, "exports"), p2strs(f.Root, "exports")) {
		t.Fatal("exports lost")
	}
	if strings.TrimSpace("") != "" {
		t.Fatal()
	}
}

func TestP2TSClassFacts(t *testing.T) {
	f := p2build(t, "class S extends Base implements I, J<T> {\n repo: Repo;\n x = new X();\n constructor(private readonly r: Repo, p: string) {}\n}\n")
	c := p2find(f, func(n *ir.IRNode) bool { return n.Kind == ir.NodeKindClass })
	if !reflect.DeepEqual(p2strs(c, "bases"), []string{"Base"}) || !reflect.DeepEqual(p2strs(c, "implements"), []string{"I", "J"}) {
		t.Fatalf("heritage %v", c.Attrs)
	}
	if !reflect.DeepEqual(p2strs(c, "field_types"), []string{"repo|Repo|", "x||X"}) {
		t.Fatalf("fields %v", p2strs(c, "field_types"))
	}
	ctor := p2find(f, func(n *ir.IRNode) bool { return n.Attrs["method_name"] == "constructor" })
	if !reflect.DeepEqual(p2strs(ctor, "param_modifiers"), []string{"private readonly", ""}) {
		t.Fatalf("param_modifiers %v", ctor.Attrs)
	}
}
