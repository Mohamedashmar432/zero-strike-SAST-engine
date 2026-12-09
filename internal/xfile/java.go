package xfile

import (
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// Java resolver (Phase 2 WP8). It turns hand-extracted FileFacts into a
// Resolution: call targets, external calls, `new` classes and ancestor chains.
// Anything it cannot prove stays out of the Resolution and behaves as today.
//
// Conventions assumed of extraction (WP4):
//   - Class.Name is the simple name, "Outer.Inner" for a nested type; the FQN
//     is Package + "." + Name.
//   - Func.Class and Class.Methods agree; Class.Methods is authoritative.
//   - Constructors are Funcs whose Name equals the class's last name segment.
//   - A Class.Fields / Binding.TypeExpr may carry "DeclaredType|NewClass".
//   - A method with no body (abstract or interface) has a zero Ret and no
//     call sites; such a Func is never a call target.

func init() { Register(core.LangJava, resolveJava) }

type jKind int

const (
	jUnres jKind = iota // not known; behaves as today
	jProj               // a project class
	jExt                // provably not project code
)

type jType struct {
	kind jKind
	ref  ClassRef
}

type jCall struct {
	targets []FuncRef
	ext     bool
	newOf   *ClassRef
	done    bool
}

type javaRes struct {
	x         *ProjectIndex
	byFQN     map[string][]ClassRef
	funcClass map[int][]int // file -> func index -> class index (-1)
	anc       map[ClassRef][]ClassRef
	extBases  map[ClassRef][]string
	impls     map[ClassRef][]ClassRef // interface -> direct implementing classes
	calls     map[CallRef]*jCall
	busy      map[CallRef]bool
}

func resolveJava(x *ProjectIndex) *Resolution {
	r := NewResolution()
	j := &javaRes{
		x:         x,
		byFQN:     map[string][]ClassRef{},
		funcClass: map[int][]int{},
		anc:       map[ClassRef][]ClassRef{},
		extBases:  map[ClassRef][]string{},
		impls:     map[ClassRef][]ClassRef{},
		calls:     map[CallRef]*jCall{},
		busy:      map[CallRef]bool{},
	}
	var files []int
	for fi, f := range x.Files {
		if f.Lang != core.LangJava {
			continue
		}
		files = append(files, fi)
		fc := make([]int, len(f.Funcs))
		for i := range fc {
			fc[i] = -1
		}
		for ci, c := range f.Classes {
			for _, m := range c.Methods {
				if m >= 0 && m < len(fc) {
					fc[m] = ci
				}
			}
			fq := j.fqn(fi, ci)
			j.byFQN[fq] = append(j.byFQN[fq], ClassRef{fi, ci})
		}
		j.funcClass[fi] = fc
	}
	if len(files) == 0 {
		return r
	}
	for _, fi := range files {
		for ci := range x.Files[fi].Classes {
			ref := ClassRef{fi, ci}
			a, ext := j.computeAncestors(ref)
			if len(a) > 0 {
				r.Ancestors[ref] = a
			}
			if len(ext) > 0 {
				r.ExternalBases[ref] = ext
			}
			j.anc[ref] = a
			j.extBases[ref] = ext
		}
	}
	j.computeImplementers(files)
	for _, fi := range files {
		for ci := range x.Files[fi].Calls {
			ref := CallRef{fi, ci}
			info := j.call(ref)
			if len(info.targets) > 0 {
				r.Targets[ref] = info.targets
			}
			if info.ext {
				r.External[ref] = true
			}
			if info.newOf != nil {
				r.NewOf[ref] = *info.newOf
			}
		}
	}
	return r
}

func (j *javaRes) fqn(fi, ci int) string {
	f := j.x.Files[fi]
	if f.Package == "" {
		return f.Classes[ci].Name
	}
	return f.Package + "." + f.Classes[ci].Name
}

func lastSeg(s string) string {
	if i := strings.LastIndex(s, "."); i >= 0 {
		return s[i+1:]
	}
	return s
}

// stripType removes annotations, generics, `final` and reports arrays.
func stripType(s string) (name string, array bool) {
	s = strings.TrimSpace(s)
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '<':
			depth++
		case r == '>':
			if depth > 0 {
				depth--
			}
		case depth == 0:
			b.WriteRune(r)
		}
	}
	s = strings.TrimSpace(b.String())
	for strings.HasPrefix(s, "@") { // leading annotation
		if i := strings.IndexAny(s, " \t"); i > 0 {
			s = strings.TrimSpace(s[i:])
		} else {
			break
		}
	}
	s = strings.TrimSpace(strings.TrimPrefix(s, "final "))
	if strings.Contains(s, "[") {
		return "", true
	}
	return strings.ReplaceAll(s, " ", ""), false
}

var javaPrimitives = map[string]bool{"int": true, "long": true, "short": true, "byte": true,
	"char": true, "boolean": true, "float": true, "double": true, "void": true}

func (j *javaRes) lookupFQN(name string) (ClassRef, int) {
	refs := j.byFQN[name]
	if len(refs) == 1 {
		return refs[0], 1
	}
	return ClassRef{}, len(refs)
}

// resolveSimple resolves a simple type name from class ci (-1 = none) of file fi.
func (j *javaRes) resolveSimple(fi, ci int, name string) jType {
	f := j.x.Files[fi]
	if ci >= 0 {
		for p := f.Classes[ci].Name; p != ""; {
			cand := p + "." + name
			for k, c := range f.Classes {
				if c.Name == cand {
					return jType{jProj, ClassRef{fi, k}}
				}
			}
			i := strings.LastIndex(p, ".")
			if i < 0 {
				break
			}
			p = p[:i]
		}
	}
	for k, c := range f.Classes {
		if c.Name == name {
			return jType{jProj, ClassRef{fi, k}}
		}
	}
	for _, im := range f.Imports {
		if im.Kind == "single" && im.Local == name && im.Source != "" {
			if ref, n := j.lookupFQN(im.Source); n == 1 {
				return jType{jProj, ref}
			} else if n > 1 {
				return jType{}
			}
			return jType{kind: jExt}
		}
	}
	pkgName := name
	if f.Package != "" {
		pkgName = f.Package + "." + name
	}
	if ref, n := j.lookupFQN(pkgName); n == 1 {
		return jType{jProj, ref}
	} else if n > 1 {
		return jType{}
	}
	var found []ClassRef
	for _, im := range f.Imports {
		if im.Kind == "ondemand" && im.Source != "" {
			if ref, n := j.lookupFQN(im.Source + "." + name); n == 1 {
				found = append(found, ref)
			} else if n > 1 {
				return jType{}
			}
		}
	}
	switch len(found) {
	case 0:
		return jType{kind: jExt}
	case 1:
		return jType{jProj, found[0]}
	}
	return jType{} // two on-demand packages hold it
}

// resolveTypeName resolves a type expression from class ci of file fi.
func (j *javaRes) resolveTypeName(fi, ci int, raw string) jType {
	name, array := stripType(raw)
	if array {
		return jType{kind: jExt}
	}
	if name == "" || name == "var" {
		return jType{}
	}
	if javaPrimitives[name] {
		return jType{kind: jExt}
	}
	if !strings.Contains(name, ".") {
		return j.resolveSimple(fi, ci, name)
	}
	if ref, n := j.lookupFQN(name); n == 1 {
		return jType{jProj, ref}
	} else if n > 1 {
		return jType{}
	}
	segs := strings.Split(name, ".")
	t := j.resolveSimple(fi, ci, segs[0])
	return j.walkSegs(t, segs[1:])
}

// walkSegs follows nested types and field types from t.
func (j *javaRes) walkSegs(t jType, segs []string) jType {
	for _, s := range segs {
		switch t.kind {
		case jExt:
			return t
		case jUnres:
			return t
		}
		base := j.fqn(t.ref.File, t.ref.Class)
		if ref, n := j.lookupFQN(base + "." + s); n == 1 {
			t = jType{jProj, ref}
			continue
		}
		ft, ok := j.fieldType(t.ref, s)
		if !ok {
			return jType{}
		}
		t = ft
	}
	return t
}

func (j *javaRes) computeAncestors(ref ClassRef) ([]ClassRef, []string) {
	var out []ClassRef
	var ext []string
	seen := map[ClassRef]bool{ref: true}
	queue := []ClassRef{ref}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		c := j.x.Files[cur.File].Classes[cur.Class]
		names := c.Bases
		if c.Interface {
			names = append(append([]string(nil), c.Bases...), c.Implements...)
		}
		for _, b := range names {
			t := j.resolveTypeName(cur.File, cur.Class, b)
			if t.kind == jProj {
				if !seen[t.ref] {
					seen[t.ref] = true
					out = append(out, t.ref)
					queue = append(queue, t.ref)
				}
				continue
			}
			if !c.Interface {
				n, _ := stripType(b)
				if n != "" {
					ext = append(ext, n)
				}
			}
		}
	}
	return out, dedupeStrings(ext)
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// superInterfaces is the transitive closure of an interface's extended interfaces.
func (j *javaRes) superInterfaces(ref ClassRef) []ClassRef {
	return j.anc[ref]
}

func (j *javaRes) computeImplementers(files []int) {
	for _, fi := range files {
		for ci, c := range j.x.Files[fi].Classes {
			if c.Interface {
				continue
			}
			me := ClassRef{fi, ci}
			seen := map[ClassRef]bool{}
			for _, n := range c.Implements {
				t := j.resolveTypeName(fi, ci, n)
				if t.kind != jProj {
					continue
				}
				for _, i := range append([]ClassRef{t.ref}, j.superInterfaces(t.ref)...) {
					if !seen[i] && j.x.Files[i.File].Classes[i.Class].Interface {
						seen[i] = true
						j.impls[i] = append(j.impls[i], me)
					}
				}
			}
		}
	}
}

func zeroDep(d Dep) bool {
	return !d.Const && !d.Source && !d.Weak && len(d.Params) == 0 && len(d.Calls) == 0 && d.San == nil
}

// hasBody: a Func with a zero Ret and no call sites is treated as body-less.
func (j *javaRes) hasBody(fi, fn int) bool {
	f := j.x.Files[fi]
	if !zeroDep(f.Funcs[fn].Ret) {
		return true
	}
	for _, c := range f.Calls {
		if c.Func == fn {
			return true
		}
	}
	return false
}

func arityOK(f Func, n int) bool {
	if f.Variadic {
		return n >= len(f.Params)-1
	}
	return n == len(f.Params)
}

// candidates returns the overload candidates of class ref by name and arity.
func (j *javaRes) candidates(ref ClassRef, name string, nargs int) []int {
	f := j.x.Files[ref.File]
	c := f.Classes[ref.Class]
	var exact, vari []int
	for _, m := range c.Methods {
		fn := f.Funcs[m]
		if fn.Name != name || fn.Name == lastSeg(c.Name) || !arityOK(fn, nargs) || !j.hasBody(ref.File, m) {
			continue
		}
		if fn.Variadic && nargs != len(fn.Params) {
			vari = append(vari, m)
		} else {
			exact = append(exact, m)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return vari
}

// lookup finds the method on ref or its project ancestors, nearest first.
func (j *javaRes) lookup(ref ClassRef, name string, nargs int, argT []string) []FuncRef {
	chain := append([]ClassRef{ref}, j.anc[ref]...)
	for _, cl := range chain {
		cands := j.candidates(cl, name, nargs)
		if len(cands) == 0 {
			continue
		}
		cands = narrowOverloads(j.x.Files[cl.File], cands, argT)
		out := make([]FuncRef, len(cands))
		for i, m := range cands {
			out[i] = FuncRef{cl.File, m}
		}
		return out
	}
	return nil
}

func isIntType(t string) bool {
	switch t {
	case "int", "Integer", "long", "Long", "short", "byte", "double", "float":
		return true
	}
	return false
}

// narrowOverloads keeps the candidates compatible with the arguments whose
// static type is trivially known; it never narrows to nothing.
func narrowOverloads(f *FileFacts, cands []int, argT []string) []int {
	if len(cands) < 2 {
		return cands
	}
	var keep []int
	for _, m := range cands {
		fn := f.Funcs[m]
		ok := true
		for i, at := range argT {
			if at == "" || i >= len(fn.ParamTypes) {
				continue
			}
			pt, _ := stripType(fn.ParamTypes[i])
			switch {
			case at == "int" && pt == "String":
				ok = false
			case at == "String" && isIntType(pt):
				ok = false
			}
		}
		if ok {
			keep = append(keep, m)
		}
	}
	if len(keep) == 0 {
		return cands
	}
	return keep
}

var javaIntCallees = map[string]bool{"Integer.parseInt": true, "Integer.valueOf": true,
	"java.lang.Integer.parseInt": true, "java.lang.Integer.valueOf": true}

// argType is the static type of an argument when it is trivially known:
// "int" for an Integer.parseInt/valueOf result, the declared type of a lone
// parameter. Everything else is "".
func argType(f *FileFacts, c *CallSite, d Dep) string {
	if d.Source || d.Weak {
		return ""
	}
	calls := append(append([]int(nil), d.Calls...), func() []int {
		if d.San != nil {
			return d.San.Calls
		}
		return nil
	}()...)
	if len(calls) == 1 && len(d.Params) == 0 && calls[0] >= 0 && calls[0] < len(f.Calls) {
		if javaIntCallees[f.Calls[calls[0]].Callee] {
			return "int"
		}
		return ""
	}
	if len(calls) == 0 && len(d.Params) == 1 && c.Func >= 0 && c.Func < len(f.Funcs) {
		fn := f.Funcs[c.Func]
		if p := d.Params[0]; p < len(fn.ParamTypes) {
			t, _ := stripType(fn.ParamTypes[p])
			switch {
			case t == "String":
				return "String"
			case isIntType(t):
				return "int"
			}
		}
	}
	return ""
}

// fieldType resolves the type of field name on ref or its ancestors.
func (j *javaRes) fieldType(ref ClassRef, name string) (jType, bool) {
	for _, cl := range append([]ClassRef{ref}, j.anc[ref]...) {
		if t, ok := j.fieldTypeOn(cl, name); ok {
			return t, true
		}
	}
	return jType{}, false
}

func (j *javaRes) fieldTypeOn(cl ClassRef, name string) (jType, bool) {
	f := j.x.Files[cl.File]
	c := f.Classes[cl.Class]
	var declared []string
	var inits []jType
	found := false
	for _, b := range c.Fields {
		if b.Name != name {
			continue
		}
		found = true
		parts := strings.SplitN(b.TypeExpr, "|", 2)
		if parts[0] != "" {
			declared = append(declared, parts[0])
		}
		if len(parts) == 2 && parts[1] != "" {
			inits = append(inits, j.resolveTypeName(cl.File, cl.Class, parts[1]))
		}
	}
	for _, m := range c.Methods {
		fn := f.Funcs[m]
		for _, b := range fn.ThisFields {
			if b.Name != name {
				continue
			}
			found = true
			if b.TypeExpr != "" {
				parts := strings.Split(b.TypeExpr, "|")
				inits = append(inits, j.resolveTypeName(cl.File, cl.Class, parts[len(parts)-1]))
			} else if b.FromParam >= 0 && b.FromParam < len(fn.ParamTypes) {
				declared = append(declared, fn.ParamTypes[b.FromParam])
			}
		}
	}
	if !found {
		return jType{}, false
	}
	if t, ok := uniqueType(inits); ok && t.kind == jProj {
		return t, true // a concrete initialiser wins over a declared interface
	}
	var ds []jType
	for _, d := range declared {
		ds = append(ds, j.resolveTypeName(cl.File, cl.Class, d))
	}
	if t, ok := uniqueType(ds); ok {
		return t, true
	}
	if len(ds) == 0 {
		if t, ok := uniqueType(inits); ok {
			return t, true
		}
	}
	return jType{}, true
}

func uniqueType(ts []jType) (jType, bool) {
	if len(ts) == 0 {
		return jType{}, false
	}
	first := ts[0]
	for _, t := range ts[1:] {
		if t != first {
			return jType{}, false
		}
	}
	return first, first.kind != jUnres
}

// enclosing returns the lexically enclosing classes of ci (nearest first,
// ci itself included).
func (j *javaRes) enclosing(fi, ci int) []ClassRef {
	if ci < 0 {
		return nil
	}
	f := j.x.Files[fi]
	out := []ClassRef{{fi, ci}}
	p := f.Classes[ci].Name
	for {
		i := strings.LastIndex(p, ".")
		if i < 0 {
			break
		}
		p = p[:i]
		for k, c := range f.Classes {
			if c.Name == p {
				out = append(out, ClassRef{fi, k})
				break
			}
		}
	}
	return out
}

// varType resolves a variable visible at call site c: locals, parameters, then fields.
func (j *javaRes) varType(fi int, c *CallSite, name string) (jType, bool) {
	f := j.x.Files[fi]
	ci := -1
	if c.Func >= 0 {
		ci = j.funcClass[fi][c.Func]
		fn := f.Funcs[c.Func]
		var ts []jType
		found := false
		for _, b := range fn.Locals {
			if b.Name != name {
				continue
			}
			found = true
			ts = append(ts, j.bindingType(fi, ci, fn, b))
		}
		if found {
			t, _ := uniqueType(ts)
			return t, true
		}
		for i, p := range fn.Params {
			if p == name {
				if i < len(fn.ParamTypes) {
					return j.resolveTypeName(fi, ci, fn.ParamTypes[i]), true
				}
				return jType{}, true
			}
		}
	}
	for _, cl := range j.enclosing(fi, ci) {
		if t, ok := j.fieldType(cl, name); ok {
			return t, true
		}
	}
	return jType{}, false
}

func (j *javaRes) bindingType(fi, ci int, fn Func, b Binding) jType {
	if b.TypeExpr != "" {
		parts := strings.Split(b.TypeExpr, "|")
		if t := j.resolveTypeName(fi, ci, parts[len(parts)-1]); t.kind != jUnres {
			return t
		}
	}
	if b.FromCall >= 0 && b.FromCall < len(j.x.Files[fi].Calls) {
		return j.resultType(CallRef{fi, b.FromCall})
	}
	if b.FromParam >= 0 && b.FromParam < len(fn.ParamTypes) {
		return j.resolveTypeName(fi, ci, fn.ParamTypes[b.FromParam])
	}
	return jType{}
}

// resultType is the static type of a call's value when known.
func (j *javaRes) resultType(ref CallRef) jType {
	info := j.call(ref)
	if info.newOf != nil {
		return jType{jProj, *info.newOf}
	}
	if len(info.targets) > 0 {
		var ts []jType
		for _, t := range info.targets {
			f := j.x.Files[t.File]
			fn := f.Funcs[t.Func]
			if fn.RetType == "" {
				return jType{}
			}
			ts = append(ts, j.resolveTypeName(t.File, j.funcClass[t.File][t.Func], fn.RetType))
		}
		t, _ := uniqueType(ts)
		return t
	}
	if info.ext {
		return jType{kind: jExt}
	}
	return jType{}
}

func (j *javaRes) call(ref CallRef) *jCall {
	if info, ok := j.calls[ref]; ok && info.done {
		return info
	}
	info := &jCall{}
	if j.busy[ref] {
		return info // cycle: unresolved, not cached
	}
	j.busy[ref] = true
	j.resolveCall(ref, info)
	delete(j.busy, ref)
	info.done = true
	j.calls[ref] = info
	return info
}

func (j *javaRes) resolveCall(ref CallRef, info *jCall) {
	fi := ref.File
	f := j.x.Files[fi]
	c := &f.Calls[ref.Call]
	ci := -1
	if c.Func >= 0 && c.Func < len(f.Funcs) {
		ci = j.funcClass[fi][c.Func]
	}
	if c.New {
		name := c.Callee
		if len(name) > 3 && strings.HasPrefix(name, "new") && name[3] >= 'A' && name[3] <= 'Z' {
			name = name[3:]
		}
		t := j.resolveTypeName(fi, ci, name)
		switch t.kind {
		case jProj:
			r := t.ref
			info.newOf = &r
		case jExt:
			info.ext = true
		}
		return
	}
	argT := make([]string, len(c.Args))
	for i, a := range c.Args {
		argT[i] = argType(f, c, a)
	}
	n := len(c.Args)
	onType := func(t jType) {
		switch t.kind {
		case jExt:
			info.ext = true
		case jProj:
			info.targets = j.methodOn(t.ref, c.Name, n, argT)
		}
	}
	switch {
	case c.RecvCall >= 0 && c.RecvCall < len(f.Calls) && c.RecvCall != ref.Call:
		onType(j.resultType(CallRef{fi, c.RecvCall}))
	case c.Recv == "":
		j.bare(fi, ci, c, n, argT, info)
	case c.Recv == "this":
		if ci >= 0 {
			info.targets = j.lookup(ClassRef{fi, ci}, c.Name, n, argT)
		}
	case c.Recv == "super":
		if ci >= 0 {
			for _, a := range j.anc[ClassRef{fi, ci}] {
				if ts := j.lookup(a, c.Name, n, argT); len(ts) > 0 {
					info.targets = ts
					break
				}
			}
		}
	default:
		onType(j.recvType(fi, ci, c))
	}
}

// methodOn resolves a method on a receiver of project type t. A declared
// interface resolves to its single project implementer; classes resolve up
// the extends chain only.
func (j *javaRes) methodOn(t ClassRef, name string, n int, argT []string) []FuncRef {
	if j.x.Files[t.File].Classes[t.Class].Interface {
		impl := j.impls[t]
		if len(impl) != 1 {
			return nil
		}
		return j.lookup(impl[0], name, n, argT)
	}
	return j.lookup(t, name, n, argT)
}

// bare resolves `m(...)`: current class and its chain, enclosing classes,
// then static imports.
func (j *javaRes) bare(fi, ci int, c *CallSite, n int, argT []string, info *jCall) {
	for _, cl := range j.enclosing(fi, ci) {
		if ts := j.lookup(cl, c.Name, n, argT); len(ts) > 0 {
			info.targets = ts
			return
		}
	}
	for _, im := range j.x.Files[fi].Imports {
		switch im.Kind {
		case "static":
			if im.Local != c.Name || im.Source == "" {
				continue
			}
			cls := im.Source[:max(strings.LastIndex(im.Source, "."), 0)]
			if ref, k := j.lookupFQN(cls); k == 1 {
				if ts := j.methodOn(ref, c.Name, n, argT); len(ts) > 0 {
					info.targets = ts
					return
				}
			} else if k == 0 {
				info.ext = true
				return
			}
		case "static-ondemand":
			if ref, k := j.lookupFQN(im.Source); k == 1 {
				if ts := j.methodOn(ref, c.Name, n, argT); len(ts) > 0 {
					info.targets = ts
					return
				}
			}
		}
	}
}

// recvType is the static type of a dotted or simple receiver expression.
func (j *javaRes) recvType(fi, ci int, c *CallSite) jType {
	segs := strings.Split(c.Recv, ".")
	first := segs[0]
	var t jType
	rest := segs[1:]
	switch {
	case first == "this":
		if ci < 0 {
			return jType{}
		}
		t = jType{jProj, ClassRef{fi, ci}}
	default:
		if vt, ok := j.varType(fi, c, first); ok {
			t = vt
			break
		}
		if len(segs) > 1 {
			if ref, k := j.lookupFQN(c.Recv); k == 1 {
				return jType{jProj, ref}
			}
		}
		t = j.resolveSimple(fi, ci, first)
		if t.kind == jExt && first != "" && first[0] >= 'a' && first[0] <= 'z' && j.openBases(fi, ci) {
			return jType{} // may be a field inherited from an unknown base
		}
	}
	return j.walkSegs(t, rest)
}

func (j *javaRes) openBases(fi, ci int) bool {
	for _, cl := range j.enclosing(fi, ci) {
		if len(j.extBases[cl]) > 0 {
			return true
		}
	}
	return false
}
