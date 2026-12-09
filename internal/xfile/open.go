package xfile

import "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"

// langGroup puts JavaScript and TypeScript in one name space: they import each
// other and share call and value-reference names.
func langGroup(l core.Language) string {
	if l == core.LangJavaScript || l == core.LangTypeScript {
		return "js"
	}
	return string(l)
}

func groupKey(group, name string) string { return group + "\x00" + name }

func isEntry(f *Func) bool {
	for _, l := range f.Entry {
		if l != Bottom {
			return true
		}
	}
	return false
}

// constructorLike reports names a constructor call can be written as instead of
// the method's own name (`Cls(...)` for `__init__`, `new Cls(...)`).
func constructorLike(f *Func) bool {
	return f.Class != "" && (f.Name == "__init__" || f.Name == "constructor" || f.Name == f.Class)
}

// computeOpen marks the functions whose callers cannot all be seen (2.3):
//
//	(a) no resolved call site targets it and it is not a framework entry;
//	(b) its name is used as a value (passed, assigned, returned) in a project
//	    file of the same language;
//	(c) an unresolved, non-external call site anywhere has its name as the last
//	    callee segment;
//	(d) its file is Dynamic;
//	(e) the summary fixpoint capped it (already in s.capped).
func (s *solver) computeOpen() {
	targeted := map[FuncRef]bool{}
	valueRef := map[string]bool{}
	unresolved := map[string]bool{}
	for fi, file := range s.x.Files {
		g := langGroup(file.Lang)
		for _, n := range file.ValueRefs {
			valueRef[groupKey(g, n)] = true
		}
		for ci := range file.Calls {
			ref := CallRef{File: fi, Call: ci}
			for _, t := range s.r.Targets[ref] {
				targeted[t] = true
			}
			if s.usableTargets(fi, ci) == nil && !s.r.External[ref] {
				unresolved[groupKey(g, file.Calls[ci].Name)] = true
			}
		}
	}
	s.forEachFunc(func(f FuncRef) {
		fn := s.fn(f)
		file := s.x.Files[f.File]
		g := langGroup(file.Lang)
		switch {
		case s.capped[f]: // (e)
		case file.Dynamic: // (d)
		case !targeted[f] && !isEntry(fn): // (a)
		case valueRef[groupKey(g, fn.Name)]: // (b)
		case unresolved[groupKey(g, fn.Name)]: // (c)
		case constructorLike(fn) && unresolved[groupKey(g, fn.Class)]: // (c), constructor form
		default:
			return
		}
		s.open[f] = true
	})
}
