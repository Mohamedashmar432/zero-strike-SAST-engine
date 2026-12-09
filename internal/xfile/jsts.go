package xfile

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// JavaScript / TypeScript resolver (WP7). Everything here is conservative: a
// call resolves only when exactly one project function is provably the target;
// anything else stays unresolved and behaves exactly as it does without
// cross-file analysis.

func init() {
	// One resolver serves both languages; registering it under JavaScript only
	// avoids running it twice (ResolveAll runs one function per language).
	Register(core.LangJavaScript, resolveJSTS)
	Register(core.LangTypeScript, func(*ProjectIndex) *Resolution { return NewResolution() })
}

// jsGlobals are receiver roots (and bare callees) that are never project code
// when no project declaration of the same name is in scope.
var jsGlobals = map[string]bool{
	"console": true, "JSON": true, "Math": true, "Object": true, "Array": true,
	"Promise": true, "Date": true, "Number": true, "String": true, "Boolean": true,
	"Symbol": true, "RegExp": true, "Error": true, "Map": true, "Set": true,
	"document": true, "window": true, "process": true, "Buffer": true,
	"require": true,
}

var jsPathRe = regexp.MustCompile(`^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$`)

type entKind uint8

const (
	entNone  entKind = iota // unknown or ambiguous
	entFunc                 // a project function
	entClass                // a project class (the class object: statics, `new`)
	entInst                 // an instance of a project class
	entMod                  // a project module object
	entExt                  // something provably outside the project
)

type ent struct {
	kind entKind
	fn   FuncRef
	cls  ClassRef
	file int
}

type callOut struct {
	targets []FuncRef
	newOf   *ClassRef
	ext     bool
}

type ancInfo struct {
	chain []ClassRef
	ext   []string
}

type jsRes struct {
	x     *ProjectIndex
	r     *Resolution
	mods  *jsModules
	isJS  []bool
	cls   []map[string][]int // per file: class name -> Classes indices
	funcs []map[string][]int // per file: top-level function name -> Funcs indices
	impls map[ClassRef][]ClassRef
	anc   map[ClassRef]*ancInfo
	calls map[CallRef]*callOut
	busy  map[CallRef]bool
	ancBz map[ClassRef]bool
}

func resolveJSTS(x *ProjectIndex) *Resolution {
	r := NewResolution()
	j := &jsRes{
		x: x, r: r, mods: newJSModules(x),
		isJS:  make([]bool, len(x.Files)),
		cls:   make([]map[string][]int, len(x.Files)),
		funcs: make([]map[string][]int, len(x.Files)),
		anc:   map[ClassRef]*ancInfo{}, calls: map[CallRef]*callOut{}, busy: map[CallRef]bool{},
		ancBz: map[ClassRef]bool{},
	}
	found := false
	for i, f := range x.Files {
		if f.Lang != core.LangJavaScript && f.Lang != core.LangTypeScript {
			continue
		}
		j.isJS[i], found = true, true
		j.cls[i], j.funcs[i] = map[string][]int{}, map[string][]int{}
		for ci, c := range f.Classes {
			j.cls[i][c.Name] = append(j.cls[i][c.Name], ci)
		}
		for fi, fn := range f.Funcs {
			if fn.Class == "" {
				j.funcs[i][fn.Name] = append(j.funcs[i][fn.Name], fi)
			}
		}
	}
	if !found {
		return r
	}
	j.buildImpls()
	for fi, f := range x.Files {
		if !j.isJS[fi] {
			continue
		}
		for ci, c := range f.Classes {
			if c.Interface {
				continue
			}
			ref := ClassRef{fi, ci}
			if a := j.ancestors(ref); len(a.chain) > 0 || len(a.ext) > 0 {
				if len(a.chain) > 0 {
					r.Ancestors[ref] = append([]ClassRef(nil), a.chain...)
				}
				if len(a.ext) > 0 {
					r.ExternalBases[ref] = append([]string(nil), a.ext...)
				}
			}
		}
	}
	for fi, f := range x.Files {
		if !j.isJS[fi] {
			continue
		}
		for ci := range f.Calls {
			o := j.call(fi, ci)
			k := CallRef{fi, ci}
			if len(o.targets) > 0 {
				r.Targets[k] = append([]FuncRef(nil), o.targets...)
			} else if o.ext {
				r.External[k] = true
			}
			if o.newOf != nil {
				r.NewOf[k] = *o.newOf
			}
		}
	}
	return r
}

// ---- names, imports, exports ------------------------------------------------

func (j *jsRes) lookupName(f int, name string, depth int, seen map[string]bool) (ent, bool) {
	if depth > 8 {
		return ent{}, true
	}
	key := fmt.Sprintf("n%d\x00%s", f, name)
	if seen[key] {
		return ent{}, true
	}
	seen[key] = true
	defer delete(seen, key)
	ff := j.x.Files[f]
	var cands []ent
	declared := false
	ctor := false
	for _, ci := range j.cls[f][name] {
		declared = true
		if ff.Classes[ci].CtorFunc {
			ctor = true
		}
		cands = append(cands, ent{kind: entClass, cls: ClassRef{f, ci}})
	}
	for _, fi := range j.funcs[f][name] {
		declared = true
		if !ctor {
			cands = append(cands, ent{kind: entFunc, fn: FuncRef{f, fi}})
		}
	}
	for _, b := range ff.ModuleBindings {
		if b.Name != name || j.isRequireBinding(ff, b) || isRequireImportLocal(ff, name) {
			continue
		}
		declared = true
		if c, ok := j.bindingType(f, -1, b); ok {
			cands = append(cands, ent{kind: entInst, cls: c})
		} else {
			cands = append(cands, ent{})
		}
	}
	for _, imp := range ff.Imports {
		if imp.Local != name {
			continue
		}
		declared = true
		cands = append(cands, j.resolveImport(f, imp, depth+1, seen))
	}
	return reduceEnts(cands), declared
}

func reduceEnts(cands []ent) ent {
	if len(cands) == 0 {
		return ent{}
	}
	for _, c := range cands[1:] {
		if c != cands[0] {
			return ent{}
		}
	}
	return cands[0]
}

func (j *jsRes) isRequireBinding(ff *FileFacts, b Binding) bool {
	if b.FromCall < 0 || b.FromCall >= len(ff.Calls) {
		return false
	}
	cal := ff.Calls[b.FromCall].Callee
	return cal == "require" || strings.HasPrefix(cal, "require(") || strings.HasPrefix(cal, "import(")
}

// isRequireImportLocal reports whether name is the local of a CommonJS
// require import (`const D = require('./m').D`). That declaration is also a
// binding whose initialiser is a member access, not a call, so it carries no
// FromCall; counting it as an untyped local would conflict with the import
// candidate and leave the class unresolved.
func isRequireImportLocal(ff *FileFacts, name string) bool {
	for _, imp := range ff.Imports {
		if imp.Local == name && imp.Kind == "require" {
			return true
		}
	}
	return false
}

func (j *jsRes) resolveImport(f int, imp Import, depth int, seen map[string]bool) ent {
	sr := j.mods.resolve(j.x.Files[f].Path, imp.Source)
	switch sr.kind {
	case specExternal:
		return ent{kind: entExt}
	case specFile:
		t := sr.file
		switch imp.Imported {
		case "":
			return j.moduleValue(t, depth, seen)
		case "*":
			return ent{kind: entMod, file: t}
		case "default":
			return j.exportDefault(t, depth, seen)
		default:
			return j.lookupExport(t, imp.Imported, depth, seen)
		}
	}
	return ent{}
}

func (j *jsRes) hasExport(t int, name string) bool {
	for _, e := range j.x.Files[t].Exports {
		if e.Name == name {
			return true
		}
	}
	return false
}

// moduleValue is what `require('./m')` evaluates to: module.exports when the
// module assigns it, else the module's export table.
func (j *jsRes) moduleValue(t, depth int, seen map[string]bool) ent {
	if j.hasExport(t, "=") {
		return j.lookupExport(t, "=", depth, seen)
	}
	return ent{kind: entMod, file: t}
}

// exportDefault is the ES default export; a CommonJS module imported by ES
// default yields module.exports (interop).
func (j *jsRes) exportDefault(t, depth int, seen map[string]bool) ent {
	if j.hasExport(t, "default") {
		return j.lookupExport(t, "default", depth, seen)
	}
	if j.hasExport(t, "=") {
		return j.lookupExport(t, "=", depth, seen)
	}
	return ent{}
}

func (j *jsRes) lookupExport(t int, name string, depth int, seen map[string]bool) ent {
	if depth > 8 {
		return ent{}
	}
	key := fmt.Sprintf("x%d\x00%s", t, name)
	if seen[key] {
		return ent{}
	}
	seen[key] = true
	defer delete(seen, key)
	ff := j.x.Files[t]
	var cands []ent
	for _, e := range ff.Exports {
		if e.Name != name {
			continue
		}
		if e.From == "" {
			c, _ := j.lookupName(t, e.Local, depth+1, seen)
			cands = append(cands, c)
			continue
		}
		sr := j.mods.resolve(ff.Path, e.From)
		switch {
		case sr.kind == specExternal:
			cands = append(cands, ent{kind: entExt})
		case sr.kind != specFile:
			cands = append(cands, ent{})
		case e.Local == "*":
			cands = append(cands, ent{kind: entMod, file: sr.file})
		case e.Local == "default":
			cands = append(cands, j.exportDefault(sr.file, depth+1, seen))
		default:
			cands = append(cands, j.lookupExport(sr.file, e.Local, depth+1, seen))
		}
	}
	if len(cands) == 0 && name != "default" && name != "=" {
		for _, e := range ff.Exports {
			if e.Name != "*" || e.From == "" {
				continue
			}
			sr := j.mods.resolve(ff.Path, e.From)
			if sr.kind != specFile {
				continue
			}
			if c := j.lookupExport(sr.file, name, depth+1, seen); c.kind != entNone {
				cands = append(cands, c)
			}
		}
	}
	return reduceEnts(cands)
}

// ---- types, classes ---------------------------------------------------------

// rawClass resolves a type expression to a project class or interface
// without mapping interfaces to implementations.
func (j *jsRes) rawClass(f int, expr string) (ClassRef, bool) {
	var parts []string
	for _, p := range strings.Split(expr, "|") {
		p = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(p), "readonly "))
		switch p {
		case "", "null", "undefined", "never":
			continue
		}
		parts = append(parts, p)
	}
	if len(parts) != 1 {
		return ClassRef{}, false
	}
	p := parts[0]
	if i := strings.IndexByte(p, '<'); i >= 0 {
		p = p[:i]
	}
	if !jsPathRe.MatchString(p) {
		return ClassRef{}, false
	}
	segs := strings.Split(p, ".")
	e, _ := j.lookupName(f, segs[0], 0, map[string]bool{})
	for _, s := range segs[1:] {
		if e.kind != entMod {
			return ClassRef{}, false
		}
		e = j.lookupExport(e.file, s, 0, map[string]bool{})
	}
	if e.kind != entClass {
		return ClassRef{}, false
	}
	return e.cls, true
}

func (j *jsRes) class(ref ClassRef) *Class { return &j.x.Files[ref.File].Classes[ref.Class] }

func (j *jsRes) buildImpls() {
	j.impls = map[ClassRef][]ClassRef{}
	for fi, f := range j.x.Files {
		if !j.isJS[fi] {
			continue
		}
		for ci, c := range f.Classes {
			if c.Interface {
				continue
			}
			seenI := map[ClassRef]bool{}
			for _, nm := range c.Implements {
				if ref, ok := j.rawClass(fi, nm); ok && j.class(ref).Interface && !seenI[ref] {
					seenI[ref] = true
					j.impls[ref] = append(j.impls[ref], ClassRef{fi, ci})
				}
			}
		}
	}
}

// concrete maps an interface to its single implementing project class.
func (j *jsRes) concrete(ref ClassRef) (ClassRef, bool) {
	if !j.class(ref).Interface {
		return ref, true
	}
	if im := j.impls[ref]; len(im) == 1 {
		return im[0], true
	}
	return ClassRef{}, false
}

func (j *jsRes) typeToClass(f int, expr string) (ClassRef, bool) {
	ref, ok := j.rawClass(f, expr)
	if !ok {
		return ClassRef{}, false
	}
	return j.concrete(ref)
}

func (j *jsRes) ancestors(ref ClassRef) *ancInfo {
	if a, ok := j.anc[ref]; ok {
		return a
	}
	a := &ancInfo{}
	if j.ancBz[ref] {
		return a
	}
	j.ancBz[ref] = true
	defer delete(j.ancBz, ref)
	visited := map[ClassRef]bool{ref: true}
	extSeen := map[string]bool{}
	var walk func(c ClassRef)
	walk = func(c ClassRef) {
		cl := j.class(c)
		if cl.Interface {
			return
		}
		for _, b := range cl.Bases {
			rb, ok := ClassRef{}, false
			if !strings.ContainsAny(b, "()") {
				rb, ok = j.rawClass(c.File, b)
			}
			if !ok {
				if !extSeen[b] {
					extSeen[b] = true
					a.ext = append(a.ext, b)
				}
				continue
			}
			if visited[rb] {
				continue
			}
			visited[rb] = true
			a.chain = append(a.chain, rb)
			walk(rb)
		}
	}
	walk(ref)
	j.anc[ref] = a
	return a
}

func (j *jsRes) chainOf(ref ClassRef) []ClassRef {
	return append([]ClassRef{ref}, j.ancestors(ref).chain...)
}

// findMethod finds the one method called name on ref or, nearest first, its
// ancestors. static selects static methods.
func (j *jsRes) findMethod(ref ClassRef, name string, static bool) (FuncRef, bool) {
	for _, c := range j.chainOf(ref) {
		ff := j.x.Files[c.File]
		var hits []FuncRef
		for _, mi := range ff.Classes[c.Class].Methods {
			if mi < 0 || mi >= len(ff.Funcs) {
				continue
			}
			if fn := ff.Funcs[mi]; fn.Name == name && fn.Static == static {
				hits = append(hits, FuncRef{c.File, mi})
			}
		}
		switch len(hits) {
		case 1:
			return hits[0], true
		case 0:
		default:
			return FuncRef{}, false
		}
	}
	return FuncRef{}, false
}

// ctorOf finds the constructor reached by `new` on ref: the nearest `constructor`
// method up the chain, or for a constructor function the function itself.
func (j *jsRes) ctorOf(ref ClassRef, skipSelf bool) (FuncRef, bool) {
	for n, c := range j.chainOf(ref) {
		if skipSelf && n == 0 {
			continue
		}
		ff := j.x.Files[c.File]
		cl := ff.Classes[c.Class]
		if cl.CtorFunc {
			var hits []FuncRef
			in := map[int]bool{}
			for _, mi := range cl.Methods {
				in[mi] = true
			}
			for fi, fn := range ff.Funcs {
				if fn.Name == cl.Name && (fn.Class == "" || fn.Class == cl.Name) && !in[fi] {
					hits = append(hits, FuncRef{c.File, fi})
				}
			}
			if len(hits) == 1 {
				return hits[0], true
			}
			continue
		}
		for _, mi := range cl.Methods {
			if mi >= 0 && mi < len(ff.Funcs) && ff.Funcs[mi].Name == "constructor" {
				return FuncRef{c.File, mi}, true
			}
		}
	}
	return FuncRef{}, false
}

func (j *jsRes) bindingType(f, fnIdx int, b Binding) (ClassRef, bool) {
	ff := j.x.Files[f]
	if b.TypeExpr != "" {
		if c, ok := j.typeToClass(f, b.TypeExpr); ok {
			return c, true
		}
	}
	if b.FromCall >= 0 && b.FromCall < len(ff.Calls) {
		if c, ok := j.resultType(f, b.FromCall); ok {
			return c, true
		}
	}
	if b.FromParam >= 0 && fnIdx >= 0 && fnIdx < len(ff.Funcs) {
		if pts := ff.Funcs[fnIdx].ParamTypes; b.FromParam < len(pts) && pts[b.FromParam] != "" {
			return j.typeToClass(f, pts[b.FromParam])
		}
	}
	return ClassRef{}, false
}

// resultType is the class an expression statement `call` evaluates to: `new X()`
// gives X, a resolved factory gives its RetType.
func (j *jsRes) resultType(f, ci int) (ClassRef, bool) {
	o := j.call(f, ci)
	if o.newOf != nil {
		return *o.newOf, true
	}
	var out ClassRef
	got := false
	for _, t := range o.targets {
		fn := j.x.Files[t.File].Funcs[t.Func]
		if fn.RetType == "" {
			return ClassRef{}, false
		}
		c, ok := j.typeToClass(t.File, fn.RetType)
		if !ok || (got && c != out) {
			return ClassRef{}, false
		}
		out, got = c, true
	}
	return out, got
}

// fieldEnt is the instance type of field name on ref (searching ancestors).
func (j *jsRes) fieldEnt(ref ClassRef, name string) ent {
	for _, c := range j.chainOf(ref) {
		ff := j.x.Files[c.File]
		cl := ff.Classes[c.Class]
		type item struct {
			b  Binding
			fn int
		}
		var items []item
		ctorIdx := -1
		for _, mi := range cl.Methods {
			if mi >= 0 && mi < len(ff.Funcs) && ff.Funcs[mi].Name == "constructor" {
				ctorIdx = mi
			}
		}
		for _, b := range cl.Fields {
			if b.Name == name && (b.TypeExpr != "" || b.FromCall >= 0 || b.FromParam >= 0) {
				items = append(items, item{b, ctorIdx})
			}
		}
		for _, mi := range cl.Methods {
			if mi < 0 || mi >= len(ff.Funcs) {
				continue
			}
			for _, b := range ff.Funcs[mi].ThisFields {
				if b.Name == name {
					items = append(items, item{b, mi})
				}
			}
		}
		if len(items) == 0 {
			continue
		}
		var out ClassRef
		got := false
		for _, it := range items {
			t, ok := j.bindingType(c.File, it.fn, it.b)
			if !ok || (got && t != out) {
				return ent{}
			}
			out, got = t, true
		}
		return ent{kind: entInst, cls: out}
	}
	return ent{}
}

// ---- calls ------------------------------------------------------------------

func (j *jsRes) call(f, ci int) *callOut {
	k := CallRef{f, ci}
	if o, ok := j.calls[k]; ok {
		return o
	}
	if j.busy[k] {
		return &callOut{}
	}
	j.busy[k] = true
	o := j.compute(f, ci)
	delete(j.busy, k)
	j.calls[k] = o
	return o
}

func (j *jsRes) scopeEnt(f, fnIdx int, name string) (ent, bool) {
	ff := j.x.Files[f]
	var fn *Func
	if fnIdx >= 0 && fnIdx < len(ff.Funcs) {
		fn = &ff.Funcs[fnIdx]
	}
	if name == "this" {
		if fn == nil || fn.Class == "" {
			return ent{}, true
		}
		cis := j.cls[f][fn.Class]
		if len(cis) != 1 {
			return ent{}, true
		}
		if fn.Static {
			return ent{kind: entClass, cls: ClassRef{f, cis[0]}}, true
		}
		return ent{kind: entInst, cls: ClassRef{f, cis[0]}}, true
	}
	if fn != nil {
		for i, p := range fn.Params {
			if p == name {
				if i < len(fn.ParamTypes) && fn.ParamTypes[i] != "" {
					if c, ok := j.typeToClass(f, fn.ParamTypes[i]); ok {
						return ent{kind: entInst, cls: c}, true
					}
				}
				return ent{}, true
			}
		}
		var cands []ent
		for _, b := range fn.Locals {
			if b.Name != name || j.isRequireBinding(ff, b) || isRequireImportLocal(ff, name) {
				continue
			}
			if c, ok := j.bindingType(f, fnIdx, b); ok {
				cands = append(cands, ent{kind: entInst, cls: c})
			} else {
				cands = append(cands, ent{})
			}
		}
		if len(cands) > 0 {
			return reduceEnts(cands), true
		}
		// A free identifier in a nested function (arrow, callback) is the
		// enclosing function's binding: `const dao = new Dao(db)` in a
		// constructor function, used from `this.show = (req) => dao.byId(...)`.
		// Only a name with exactly one binding there is used; a reassigned one
		// is declared but unresolved.
		for p := j.enclosingFunc(f, fnIdx); p >= 0; p = j.enclosingFunc(f, p) {
			pf := &ff.Funcs[p]
			for _, pn := range pf.Params {
				if pn == name {
					return ent{}, true
				}
			}
			var bs []Binding
			for _, b := range pf.Locals {
				if b.Name == name {
					bs = append(bs, b)
				}
			}
			switch {
			case len(bs) == 0:
				continue
			case len(bs) > 1:
				return ent{}, true
			case j.isRequireBinding(ff, bs[0]) || isRequireImportLocal(ff, name):
				continue
			}
			if c, ok := j.bindingType(f, p, bs[0]); ok {
				return ent{kind: entInst, cls: c}, true
			}
			return ent{}, true
		}
	}
	return j.lookupName(f, name, 0, map[string]bool{})
}

// enclosingFunc is the index of the innermost function whose source range
// strictly contains function fi's, or -1. Func.Key is "sl:sc-el:ec".
func (j *jsRes) enclosingFunc(f, fi int) int {
	ff := j.x.Files[f]
	if fi < 0 || fi >= len(ff.Funcs) {
		return -1
	}
	r, ok := keyRange(ff.Funcs[fi].Key)
	if !ok {
		return -1
	}
	best, bestR := -1, [4]int{}
	for i := range ff.Funcs {
		if i == fi {
			continue
		}
		c, ok := keyRange(ff.Funcs[i].Key)
		if !ok || c == r {
			continue
		}
		if !rangeContains(c, r) {
			continue
		}
		if best < 0 || rangeContains(bestR, c) {
			best, bestR = i, c
		}
	}
	return best
}

func keyRange(k string) ([4]int, bool) {
	var r [4]int
	n, err := fmt.Sscanf(k, "%d:%d-%d:%d", &r[0], &r[1], &r[2], &r[3])
	return r, err == nil && n == 4
}

// rangeContains reports whether outer spans inner (equal ranges excluded by the caller).
func rangeContains(outer, inner [4]int) bool {
	if outer[0] > inner[0] || outer[0] == inner[0] && outer[1] > inner[1] {
		return false
	}
	return outer[2] > inner[2] || outer[2] == inner[2] && outer[3] >= inner[3]
}

func (j *jsRes) member(e ent, seg string) ent {
	switch e.kind {
	case entExt:
		return e
	case entMod:
		return j.lookupExport(e.file, seg, 0, map[string]bool{})
	case entInst:
		return j.fieldEnt(e.cls, seg)
	}
	return ent{}
}

func (j *jsRes) compute(f, ci int) *callOut {
	ff := j.x.Files[f]
	c := &ff.Calls[ci]
	o := &callOut{}
	if c.Name == "" {
		return o
	}
	fnIdx := c.Func
	if c.RecvCall >= 0 {
		if c.RecvCall >= len(ff.Calls) || c.RecvCall == ci {
			return o
		}
		if rt, ok := j.resultType(f, c.RecvCall); ok && !c.New {
			j.setMethod(o, rt, c.Name, false)
			return o
		}
		if j.call(f, c.RecvCall).ext {
			o.ext = true
		}
		return o
	}
	recv := strings.ReplaceAll(strings.ReplaceAll(c.Recv, "?.", "."), "!.", ".")
	recv = strings.TrimSuffix(strings.TrimSuffix(recv, "?"), "!")
	if recv != "" && !jsPathRe.MatchString(recv) {
		return o
	}
	if recv == "" && !jsPathRe.MatchString(c.Name) && c.Name != "super" {
		return o
	}
	// The receiver (or, for a bare call, the callee name itself) as an entity.
	var base ent
	switch {
	case recv == "":
		if c.Name == "super" && !c.New {
			if fnIdx >= 0 && fnIdx < len(ff.Funcs) {
				if ce, _ := j.scopeEnt(f, fnIdx, "this"); ce.kind != entNone {
					if t, ok := j.ctorOf(classOfEnt(ce), true); ok {
						o.targets = []FuncRef{t}
					}
				}
			}
			return o
		}
		e, declared := j.scopeEnt(f, fnIdx, c.Name)
		if !declared {
			if jsGlobals[c.Name] {
				o.ext = true
			}
			return o
		}
		if c.New {
			j.setNew(o, e)
			return o
		}
		switch e.kind {
		case entFunc:
			o.targets = []FuncRef{e.fn}
		case entExt:
			o.ext = true
		}
		return o
	case recv == "super":
		if fnIdx < 0 || fnIdx >= len(ff.Funcs) || ff.Funcs[fnIdx].Class == "" {
			return o
		}
		ce, _ := j.scopeEnt(f, fnIdx, "this")
		if ce.kind != entInst && ce.kind != entClass {
			return o
		}
		cr := classOfEnt(ce)
		for _, a := range j.ancestors(cr).chain {
			if t, ok := j.findMethod(a, c.Name, ce.kind == entClass); ok {
				o.targets = []FuncRef{t}
				break
			}
		}
		return o
	case recv == "exports" || recv == "module.exports":
		base = ent{kind: entMod, file: f}
	default:
		segs := strings.Split(recv, ".")
		root, declared := j.scopeEnt(f, fnIdx, segs[0])
		if !declared {
			if jsGlobals[segs[0]] {
				o.ext = true
			}
			return o
		}
		base = root
		for _, s := range segs[1:] {
			base = j.member(base, s)
		}
	}
	if c.New {
		j.setNew(o, j.member(base, c.Name))
		if base.kind == entExt {
			o.ext = true
		}
		return o
	}
	switch base.kind {
	case entExt:
		o.ext = true
	case entMod:
		if e := j.lookupExport(base.file, c.Name, 0, map[string]bool{}); e.kind == entFunc {
			o.targets = []FuncRef{e.fn}
		}
	case entClass:
		j.setMethod(o, base.cls, c.Name, true)
	case entInst:
		j.setMethod(o, base.cls, c.Name, false)
	}
	return o
}

func classOfEnt(e ent) ClassRef { return e.cls }

func (j *jsRes) setMethod(o *callOut, ref ClassRef, name string, static bool) {
	if t, ok := j.findMethod(ref, name, static); ok {
		o.targets = []FuncRef{t}
	}
}

func (j *jsRes) setNew(o *callOut, e ent) {
	switch e.kind {
	case entExt:
		o.ext = true
	case entClass:
		if j.class(e.cls).Interface {
			return
		}
		ref := e.cls
		o.newOf = &ref
		if t, ok := j.ctorOf(ref, false); ok {
			o.targets = []FuncRef{t}
		}
	}
}
