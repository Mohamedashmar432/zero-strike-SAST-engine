package xfile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

func sortUniqueInts(s []int) []int {
	if len(s) == 0 {
		return nil
	}
	out := append([]int(nil), s...)
	sort.Ints(out)
	w := 1
	for i := 1; i < len(out); i++ {
		if out[i] != out[w-1] {
			out[w] = out[i]
			w++
		}
	}
	return out[:w]
}

func sortUniqueStrings(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	out := append([]string(nil), s...)
	sort.Strings(out)
	w := 1
	for i := 1; i < len(out); i++ {
		if out[i] != out[w-1] {
			out[w] = out[i]
			w++
		}
	}
	return out[:w]
}

func normDep(d *Dep) {
	d.Params = sortUniqueInts(d.Params)
	d.Calls = sortUniqueInts(d.Calls)
	if d.San != nil {
		d.San.Params = sortUniqueInts(d.San.Params)
		d.San.Calls = sortUniqueInts(d.San.Calls)
	}
}

func sortBindings(b []Binding) {
	sort.SliceStable(b, func(i, j int) bool {
		x, y := b[i], b[j]
		if x.Name != y.Name {
			return x.Name < y.Name
		}
		if x.TypeExpr != y.TypeExpr {
			return x.TypeExpr < y.TypeExpr
		}
		if x.FromCall != y.FromCall {
			return x.FromCall < y.FromCall
		}
		return x.FromParam < y.FromParam
	})
}

// Finalize sorts every slice that has no semantic order and computes Digest
// (sha256 of the canonical JSON of the facts). Funcs, Calls, Params and Bases
// keep their order: indices and MRO refer to them.
func (f *FileFacts) Finalize() {
	sort.SliceStable(f.Imports, func(i, j int) bool {
		a, b := f.Imports[i], f.Imports[j]
		if a.Local != b.Local {
			return a.Local < b.Local
		}
		if a.Imported != b.Imported {
			return a.Imported < b.Imported
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Line < b.Line
	})
	sort.SliceStable(f.Exports, func(i, j int) bool {
		a, b := f.Exports[i], f.Exports[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Local != b.Local {
			return a.Local < b.Local
		}
		return a.From < b.From
	})
	f.AllNames = sortUniqueStrings(f.AllNames)
	f.ValueRefs = sortUniqueStrings(f.ValueRefs)
	f.HighFrameworks = sortUniqueStrings(f.HighFrameworks)
	sortBindings(f.ModuleBindings)
	for i := range f.Classes {
		c := &f.Classes[i]
		c.Implements = sortUniqueStrings(c.Implements)
		c.Methods = sortUniqueInts(c.Methods)
		sortBindings(c.Fields)
	}
	sort.SliceStable(f.Classes, func(i, j int) bool {
		if f.Classes[i].Key != f.Classes[j].Key {
			return f.Classes[i].Key < f.Classes[j].Key
		}
		return f.Classes[i].ID < f.Classes[j].ID
	})
	for i := range f.Funcs {
		fn := &f.Funcs[i]
		normDep(&fn.Ret)
		sortBindings(fn.Locals)
		sortBindings(fn.ThisFields)
	}
	for i := range f.Calls {
		c := &f.Calls[i]
		for k := range c.Args {
			normDep(&c.Args[k])
		}
		for k := range c.KwArgs {
			normDep(&c.KwArgs[k])
		}
	}
	f.Digest = ""
	b, err := json.Marshal(f)
	if err != nil { // cannot happen: only plain data types
		return
	}
	sum := sha256.Sum256(b)
	f.Digest = hex.EncodeToString(sum[:])
}
