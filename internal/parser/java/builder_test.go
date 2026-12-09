//go:build cgo

package java_test

import (
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	javaparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/java"
)

func buildJava(t *testing.T, src string) *ir.IRFile {
	t.Helper()
	f, _, err := javaparser.NewIRBuilder().Build("A.java", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func strs(n *ir.IRNode, k string) []string {
	v, _ := n.Attrs[k].([]string)
	return v
}

func TestWP7a_ParamAttrArgs(t *testing.T) {
	cases := []struct {
		name, params string
		want         []string
		attrs        []string
	}{
		{"pattern", `@Pattern(regexp = "[a-z0-9-]*") String u`, []string{`Pattern(regexp = "[a-z0-9-]*")`}, []string{"Pattern"}},
		{"escaped", `@Pattern(regexp = "[a-z]\.[0-9]") String u`, []string{`Pattern(regexp = "[a-z]\.[0-9]")`}, []string{"Pattern"}},
		{"size", `@Size(max = 10) String u`, []string{`Size(max = 10)`}, []string{"Size"}},
		{"marker only", `@NotNull String u`, nil, []string{"NotNull"}},
		{"mixed", `@NotNull @Size(min = 1, max = 5) String u, String v`, []string{`Size(min = 1, max = 5)`, ""}, []string{"NotNull,Size", ""}},
		{"qualified", `@javax.validation.constraints.Min(3) String u`, []string{`Min(3)`}, []string{"Min"}},
	}
	for _, c := range cases {
		f := buildJava(t, "class A { void m("+c.params+") {} }")
		ms := ir.FindByKind(f.Root, ir.NodeKindFunction)
		if len(ms) != 1 {
			t.Fatalf("%s: %d methods", c.name, len(ms))
		}
		if got := strs(ms[0], "param_attr_args"); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: param_attr_args = %q, want %q", c.name, got, c.want)
		}
		if got := strs(ms[0], "param_attrs"); !reflect.DeepEqual(got, c.attrs) {
			t.Errorf("%s: param_attrs = %q, want %q", c.name, got, c.attrs)
		}
	}
}

func TestWP7a_FieldAttrsAndGetters(t *testing.T) {
	cases := []struct {
		name, src string
		attrs     []string
		getters   []string
	}{
		{"constraint", `class D { @Pattern(regexp = "[a-z]+") private String username; @NotNull String x;
			public String getUsername() { return this.username; } }`,
			[]string{`username|Pattern(regexp = "[a-z]+")`, `x|NotNull`}, []string{"getUsername|username"}},
		{"bare return", `class D { private String n; String getN() { return n; } String other() { return "x"; } }`,
			nil, []string{"getN|n"}},
		{"lombok data", `@Data class D { @Size(max = 3) private String name; private boolean on; }`,
			[]string{`name|Size(max = 3)`}, []string{"getName|name", "getOn|on", "isOn|on"}},
		{"lombok field", `class D { @Getter private String a; private String b; }`,
			[]string{"a|Getter"}, []string{"getA|a"}},
		{"static skipped", `@Getter class D { static String s; String t; }`,
			nil, []string{"getT|t"}},
	}
	for _, c := range cases {
		f := buildJava(t, c.src)
		cs := ir.FindByKind(f.Root, ir.NodeKindClass)
		if len(cs) != 1 {
			t.Fatalf("%s: %d classes", c.name, len(cs))
		}
		if got := strs(cs[0], "field_attrs"); !reflect.DeepEqual(got, c.attrs) {
			t.Errorf("%s: field_attrs = %q, want %q", c.name, got, c.attrs)
		}
		if got := strs(cs[0], "field_getters"); !reflect.DeepEqual(got, c.getters) {
			t.Errorf("%s: field_getters = %q, want %q", c.name, got, c.getters)
		}
	}
}
