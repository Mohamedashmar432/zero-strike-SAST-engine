package xfile

import (
	"sort"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// TypeInfo is what the project knows about one Java type, by simple name, for
// the bean-validation guards (Phase 3, WP7b).
type TypeInfo struct {
	// Enum: the type is an enum, so a value of it is one of a fixed set of constants.
	Enum bool `json:",omitempty"`
	// Clean lists the members whose value is content-constrained: a field name
	// for a field read ("username") and "()" plus the accessor for a getter call
	// ("()getUsername"). Sorted.
	Clean []string `json:",omitempty"`
}

// SimpleTypeName reduces a declared type ("java.util.List<X>", "UserForm") to
// its simple class name; "" for arrays and anything that is not a plain name.
func SimpleTypeName(t string) string {
	t = strings.TrimSpace(t)
	if i := strings.IndexByte(t, '<'); i >= 0 {
		t = t[:i]
	}
	if strings.ContainsAny(t, "[]?&, ") {
		return ""
	}
	if i := strings.LastIndexByte(t, '.'); i >= 0 {
		t = t[i+1:]
	}
	return t
}

// buildTypes computes TypeInfo for every Java class whose simple name is
// unique in the project. A name two classes share is left out: ambiguity is
// never resolved in favour of "clean".
func (s *solver) buildTypes() map[string]TypeInfo {
	by := map[string][]*Class{}
	for _, f := range s.x.Files {
		if f.Lang != core.LangJava {
			continue
		}
		for i := range f.Classes {
			c := &f.Classes[i]
			by[c.Name] = append(by[c.Name], c)
		}
	}
	enum := func(name string) bool {
		cs := by[SimpleTypeName(name)]
		return len(cs) == 1 && cs[0].Enum
	}
	out := map[string]TypeInfo{}
	names := make([]string, 0, len(by))
	for n := range by {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		cs := by[name]
		if len(cs) != 1 || name == "" {
			continue
		}
		c := cs[0]
		ti := TypeInfo{Enum: c.Enum}
		clean := map[string]bool{}
		for _, f := range c.CleanFields {
			clean[f] = true
		}
		for _, b := range c.Fields {
			if b.TypeExpr != "" && enum(b.TypeExpr) {
				clean[b.Name] = true
			}
		}
		set := map[string]bool{}
		for f := range clean {
			set[f] = true
		}
		for _, g := range c.Getters {
			if i := strings.IndexByte(g, '|'); i > 0 && clean[g[i+1:]] {
				set["()"+g[:i]] = true
			}
		}
		for m := range set {
			ti.Clean = append(ti.Clean, m)
		}
		sort.Strings(ti.Clean)
		if ti.Enum || len(ti.Clean) > 0 {
			out[name] = ti
		}
	}
	return out
}

// memberClean reports whether the member read m of a parameter of function fn
// (file fi) is a content-constrained member of the parameter's type.
func (s *solver) memberClean(fi, fn int, m *MemberRead) bool {
	if m == nil || fn < 0 || fi < 0 || fi >= len(s.x.Files) || fn >= len(s.x.Files[fi].Funcs) {
		return false
	}
	f := &s.x.Files[fi].Funcs[fn]
	if m.Param < 0 || m.Param >= len(f.ParamTypes) {
		return false
	}
	ti, ok := s.types[SimpleTypeName(f.ParamTypes[m.Param])]
	if !ok {
		return false
	}
	if m.Name == "" {
		return ti.Enum // the parameter itself: an enum value is one of its constants
	}
	i := sort.SearchStrings(ti.Clean, m.Name)
	return i < len(ti.Clean) && ti.Clean[i] == m.Name
}
