package xfile

import (
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func javaFile(path string, classes ...Class) *FileFacts {
	return &FileFacts{Path: path, Lang: core.LangJava, Classes: classes}
}

func TestSimpleTypeName(t *testing.T) {
	for in, want := range map[string]string{
		"UserForm": "UserForm", "com.x.UserForm": "UserForm", "List<String>": "List",
		"String[]": "", "? extends X": "", "": "",
	} {
		if got := SimpleTypeName(in); got != want {
			t.Errorf("SimpleTypeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildTypes(t *testing.T) {
	form := Class{
		Name: "UserForm", CleanFields: []string{"username"},
		Getters: []string{"getUsername|username", "getNick|nick", "getRole|role"},
		Fields: []Binding{{Name: "role", TypeExpr: "Role", FromCall: -1, FromParam: -1},
			{Name: "nick", TypeExpr: "String", FromCall: -1, FromParam: -1}},
	}
	role := Class{Name: "Role", Enum: true}
	x := NewIndex("", []*FileFacts{javaFile("a/UserForm.java", form), javaFile("a/Role.java", role)})
	s := &solver{x: x}
	got := s.buildTypes()
	want := []string{"()getRole", "()getUsername", "role", "username"}
	if !reflect.DeepEqual(got["UserForm"].Clean, want) {
		t.Errorf("UserForm clean = %v, want %v", got["UserForm"].Clean, want)
	}
	if !got["Role"].Enum {
		t.Error("Role must be an enum")
	}

	// Two classes of one simple name are ambiguous: neither is described.
	dup := NewIndex("", []*FileFacts{javaFile("a/UserForm.java", form), javaFile("b/UserForm.java", form)})
	if _, ok := (&solver{x: dup}).buildTypes()["UserForm"]; ok {
		t.Error("an ambiguous type name must not be resolved")
	}
	// An enum-typed field is only clean when the enum is unique.
	twoRoles := NewIndex("", []*FileFacts{javaFile("a/UserForm.java", form), javaFile("a/Role.java", role), javaFile("b/Role.java", role)})
	for _, m := range (&solver{x: twoRoles}).buildTypes()["UserForm"].Clean {
		if m == "role" || m == "()getRole" {
			t.Errorf("member %q resolved through an ambiguous enum", m)
		}
	}
}

func TestMemberClean(t *testing.T) {
	form := Class{Name: "UserForm", CleanFields: []string{"username"}, Getters: []string{"getUsername|username"}}
	role := Class{Name: "Role", Enum: true}
	f := javaFile("a/C.java")
	f.Funcs = []Func{{Name: "h", Params: []string{"form", "r", "s"}, ParamTypes: []string{"UserForm", "Role", "String"}}}
	x := NewIndex("", []*FileFacts{f, javaFile("a/UserForm.java", form), javaFile("a/Role.java", role)})
	s := &solver{x: x}
	s.types = s.buildTypes()
	ci := 0
	for i, ff := range x.Files {
		if ff.Path == "a/C.java" {
			ci = i
		}
	}
	for _, c := range []struct {
		m    *MemberRead
		want bool
	}{
		{&MemberRead{Param: 0, Name: "()getUsername"}, true},
		{&MemberRead{Param: 0, Name: "username"}, true},
		{&MemberRead{Param: 0, Name: "()getPassword"}, false},
		{&MemberRead{Param: 0, Name: ""}, false}, // the DTO itself is not an enum
		{&MemberRead{Param: 1, Name: ""}, true},  // an enum parameter
		{&MemberRead{Param: 2, Name: ""}, false}, // String is unknown
		{&MemberRead{Param: 9, Name: ""}, false},
		{nil, false},
	} {
		if got := s.memberClean(ci, 0, c.m); got != c.want {
			t.Errorf("memberClean(%+v) = %v, want %v", c.m, got, c.want)
		}
	}
}
