package xfile

import (
	"path"
	"sort"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// Python resolver (WP6). It proves exactly one target per call or leaves the
// call unresolved; unresolved behaves as today. Nothing here guesses.

func init() { Register(core.LangPython, ResolvePython) }

type pyKind uint8

const (
	peNone  pyKind = iota
	peMod          // module; file may be -1 for a namespace package directory
	peClass        // the class object itself
	peInst         // an instance of class
	peFn           // module-level function
	peExt          // provably not project code
	peSuper        // super() inside class cls
)

type pyEnt struct {
	k    pyKind
	file int
	dir  string // package directory when the module is a package
	cls  int
	fn   int
}

var pyNone = pyEnt{k: peNone, file: -1, cls: -1, fn: -1}

type pyFile struct {
	f       *FileFacts
	idx     int
	dir     string
	funcs   map[string][]int
	classes map[string][]int
	binds   map[string][]int
	imports map[string][]int
	stars   []int
}

type pyCtx struct{ fi, fn int }

type pyRes struct {
	x        *ProjectIndex
	out      *Resolution
	pfs      []*pyFile
	dirs     map[string]bool
	anc      map[ClassRef][]ClassRef
	visiting map[string]bool
}

var pyBuiltins = map[string]bool{
	"str": true, "int": true, "float": true, "bool": true, "len": true, "print": true, "open": true,
	"dict": true, "list": true, "set": true, "tuple": true, "range": true, "enumerate": true, "zip": true,
	"map": true, "filter": true, "sorted": true, "isinstance": true, "super": true, "type": true,
	"repr": true, "format": true,
}

var pyPreserving = map[string]bool{
	"staticmethod": true, "classmethod": true, "property": true, "functools.lru_cache": true,
	"lru_cache": true, "functools.cache": true, "cache": true, "functools.wraps": true,
	"abc.abstractmethod": true, "abstractmethod": true, "typing.overload": true, "overload": true,
	"override": true, "typing.override": true,
}

// Route/entry registration decorators (fwdetect cannot be imported here):
// `<obj>.<verb>` for the usual web-framework verbs.
var pyRouteVerbs = map[string]bool{
	"route": true, "get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true,
	"options": true, "websocket": true, "api_route": true, "before_request": true, "after_request": true,
	"errorhandler": true, "on_event": true, "middleware": true, "task": true, "command": true,
}

func dirOf(p string) string {
	d := path.Dir(p)
	if d == "." || d == "/" {
		return ""
	}
	return d
}

// ResolvePython resolves Python calls across the project.
func ResolvePython(x *ProjectIndex) *Resolution {
	r := &pyRes{
		x: x, out: NewResolution(), pfs: make([]*pyFile, len(x.Files)),
		dirs: map[string]bool{}, anc: map[ClassRef][]ClassRef{}, visiting: map[string]bool{},
	}
	for i, f := range x.Files {
		if f.Lang != core.LangPython {
			continue
		}
		pf := &pyFile{f: f, idx: i, dir: dirOf(f.Path), funcs: map[string][]int{}, classes: map[string][]int{},
			binds: map[string][]int{}, imports: map[string][]int{}}
		for j, fn := range f.Funcs {
			if fn.Class == "" {
				pf.funcs[fn.Name] = append(pf.funcs[fn.Name], j)
			}
		}
		for j, c := range f.Classes {
			pf.classes[c.Name] = append(pf.classes[c.Name], j)
		}
		for j, b := range f.ModuleBindings {
			pf.binds[b.Name] = append(pf.binds[b.Name], j)
		}
		for j, im := range f.Imports {
			if im.Imported == "*" {
				pf.stars = append(pf.stars, j)
			} else {
				pf.imports[im.Local] = append(pf.imports[im.Local], j)
			}
		}
		r.pfs[i] = pf
		for d := dirOf(f.Path); d != ""; d = dirOf(d) {
			r.dirs[d] = true
		}
	}
	r.buildAncestors()
	for round := 0; round < 3; round++ {
		progress := false
		for _, pf := range r.pfs {
			if pf == nil {
				continue
			}
			for ci := range pf.f.Calls {
				if r.resolveCall(pf, ci) {
					progress = true
				}
			}
		}
		if !progress {
			break
		}
	}
	return r.out
}

// ---------------------------------------------------------------- modules

func (r *pyRes) fileAt(p string) (int, bool) {
	_, i, ok := r.x.File(p)
	if !ok || r.pfs[i] == nil {
		return -1, false
	}
	return i, true
}

func (r *pyRes) modulesForPath(p string) []pyEnt {
	var out []pyEnt
	if i, ok := r.fileAt(p + ".py"); ok {
		out = append(out, pyEnt{k: peMod, file: i, cls: -1, fn: -1})
	}
	if i, ok := r.fileAt(path.Join(p, "__init__.py")); ok {
		out = append(out, pyEnt{k: peMod, file: i, dir: p, cls: -1, fn: -1})
	} else if r.dirs[p] {
		out = append(out, pyEnt{k: peMod, file: -1, dir: p, cls: -1, fn: -1})
	}
	return out
}

func dedupMods(in []pyEnt) []pyEnt {
	var out []pyEnt
	for _, e := range in {
		dup := false
		for _, o := range out {
			if o.file == e.file && o.dir == e.dir {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, e)
		}
	}
	return out
}

func (r *pyRes) resolveModule(pf *pyFile, src string) pyEnt {
	if src == "" {
		return pyNone
	}
	if strings.HasPrefix(src, ".") {
		n := 0
		for n < len(src) && src[n] == '.' {
			n++
		}
		rest := src[n:]
		base := pf.dir
		for i := 1; i < n; i++ {
			if base == "" {
				return pyNone
			}
			base = dirOf(base)
		}
		var cands []pyEnt
		if rest == "" {
			if i, ok := r.fileAt(path.Join(base, "__init__.py")); ok {
				cands = []pyEnt{{k: peMod, file: i, dir: base, cls: -1, fn: -1}}
			} else {
				cands = []pyEnt{{k: peMod, file: -1, dir: base, cls: -1, fn: -1}}
			}
		} else {
			cands = dedupMods(r.modulesForPath(path.Join(base, path.Join(strings.Split(rest, ".")...))))
		}
		if len(cands) == 1 {
			return cands[0]
		}
		return pyNone
	}
	rel := path.Join(strings.Split(src, ".")...)
	var cands []pyEnt
	for _, b := range []string{"", "src", pf.dir} {
		cands = append(cands, r.modulesForPath(path.Join(b, rel))...)
	}
	cands = dedupMods(cands)
	switch len(cands) {
	case 0:
		return pyEnt{k: peExt, file: -1, cls: -1, fn: -1}
	case 1:
		return cands[0]
	}
	return pyNone
}

func (r *pyRes) submodule(m pyEnt, name string) pyEnt {
	if m.dir == "" {
		return pyNone
	}
	c := dedupMods(r.modulesForPath(path.Join(m.dir, name)))
	if len(c) == 1 {
		return c[0]
	}
	return pyNone
}

func (r *pyRes) memberOf(m pyEnt, name string) pyEnt {
	if m.k == peExt {
		return m
	}
	if m.file >= 0 {
		if e := r.lookup(m.file, name, 0); e.k != peNone {
			return e
		}
	}
	return r.submodule(m, name)
}

func (r *pyRes) resolveImport(pf *pyFile, im Import, depth int) pyEnt {
	src := im.Source
	whole := im.Imported == ""
	// `import a.b` binds the top-level package `a`.
	if whole && strings.Contains(src, ".") && !strings.HasPrefix(src, ".") &&
		im.Local == strings.SplitN(src, ".", 2)[0] {
		src = im.Local
	}
	m := r.resolveModule(pf, src)
	if m.k != peMod {
		return m
	}
	if whole || im.Imported == "*" {
		return m
	}
	name := im.Imported
	if m.file >= 0 {
		if e := r.lookupDepth(m.file, name, depth+1); e.k != peNone {
			return e
		}
	}
	return r.submodule(m, name)
}

// ----------------------------------------------------------------- lookup

func (r *pyRes) lookup(fi int, name string, _ int) pyEnt { return r.lookupDepth(fi, name, 0) }

func (r *pyRes) lookupDepth(fi int, name string, depth int) pyEnt {
	pf := r.pfs[fi]
	if pf == nil || depth > 5 {
		return pyNone
	}
	key := pf.f.Path + "\x00" + name
	if r.visiting[key] {
		return pyNone
	}
	r.visiting[key] = true
	defer delete(r.visiting, key)

	fns, cls := pf.funcs[name], pf.classes[name]
	if len(fns)+len(cls) > 0 {
		if len(fns) == 1 && len(cls) == 0 {
			return pyEnt{k: peFn, file: fi, cls: -1, fn: fns[0]}
		}
		if len(cls) == 1 && len(fns) == 0 {
			return pyEnt{k: peClass, file: fi, cls: cls[0], fn: -1}
		}
		return pyNone
	}
	if bs := pf.binds[name]; len(bs) > 0 {
		var got pyEnt
		for k, bi := range bs {
			e := r.bindingEnt(fi, pf.f.ModuleBindings[bi], -1)
			if e.k == peNone || (k > 0 && !sameEnt(e, got)) {
				return pyNone
			}
			got = e
		}
		return got
	}
	if is := pf.imports[name]; len(is) > 0 {
		var got pyEnt
		for k, ii := range is {
			e := r.resolveImport(pf, pf.f.Imports[ii], depth)
			if e.k == peNone || (k > 0 && !sameEnt(e, got)) {
				return pyNone
			}
			got = e
		}
		return got
	}
	var got pyEnt
	for _, si := range pf.stars {
		m := r.resolveModule(pf, pf.f.Imports[si].Source)
		if m.k != peMod || m.file < 0 || !r.exported(m.file, name) {
			continue
		}
		e := r.lookupDepth(m.file, name, depth+1)
		if e.k == peNone {
			continue
		}
		if got.k != peNone && !sameEnt(got, e) {
			return pyNone
		}
		got = e
	}
	return got
}

func (r *pyRes) exported(fi int, name string) bool {
	f := r.pfs[fi].f
	if f.HasAll {
		for _, n := range f.AllNames {
			if n == name {
				return true
			}
		}
		return false
	}
	return !strings.HasPrefix(name, "_")
}

func sameEnt(a, b pyEnt) bool { return a == b }

// ------------------------------------------------------------------ types

func splitTop(s string, sep byte) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[', '(':
			depth++
		case ']', ')':
			depth--
		case sep:
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

func nonNone(parts []string) []string {
	var out []string
	for _, p := range parts {
		if p != "None" && p != "" {
			out = append(out, p)
		}
	}
	return out
}

func normalizeType(s string) string {
	s = strings.NewReplacer(" ", "", "\"", "", "'", "").Replace(s)
	for i := 0; i < 6; i++ {
		s = strings.TrimPrefix(s, "typing.")
		switch {
		case strings.HasPrefix(s, "Optional[") && strings.HasSuffix(s, "]"):
			s = s[len("Optional[") : len(s)-1]
		case strings.HasPrefix(s, "Annotated[") && strings.HasSuffix(s, "]"):
			s = splitTop(s[len("Annotated["):len(s)-1], ',')[0]
		case strings.HasPrefix(s, "Union[") && strings.HasSuffix(s, "]"):
			p := nonNone(splitTop(s[len("Union["):len(s)-1], ','))
			if len(p) != 1 {
				return ""
			}
			s = p[0]
		case strings.Contains(s, "|"):
			p := nonNone(splitTop(s, '|'))
			if len(p) != 1 {
				return ""
			}
			s = p[0]
		default:
			if strings.ContainsAny(s, "[(") {
				return ""
			}
			return s
		}
	}
	return ""
}

// typeEnt maps a type expression, in the scope of file fi, to an instance.
func (r *pyRes) typeEnt(fi int, expr string) pyEnt {
	n := normalizeType(expr)
	if n == "" {
		return pyNone
	}
	e := r.evalPath(pyCtx{fi, -1}, strings.Split(n, "."))
	return r.asInstance(e)
}

// asInstance turns a class (an annotation) or a function (its RetType) into an instance.
func (r *pyRes) asInstance(e pyEnt) pyEnt {
	switch e.k {
	case peClass:
		return pyEnt{k: peInst, file: e.file, cls: e.cls, fn: -1}
	case peFn:
		fn := r.pfs[e.file].f.Funcs[e.fn]
		if fn.RetType != "" {
			if t := r.typeEnt(e.file, fn.RetType); t.k == peInst {
				return t
			}
		}
	case peInst:
		return e
	}
	return pyNone
}

func (r *pyRes) callResult(fi, ci int) pyEnt {
	cr := CallRef{fi, ci}
	if c, ok := r.out.NewOf[cr]; ok {
		return pyEnt{k: peInst, file: c.File, cls: c.Class, fn: -1}
	}
	if t := r.out.Targets[cr]; len(t) == 1 {
		return r.asInstance(pyEnt{k: peFn, file: t[0].File, fn: t[0].Func, cls: -1})
	}
	return pyNone
}

func (r *pyRes) bindingEnt(fi int, b Binding, fnIdx int) pyEnt {
	if b.TypeExpr != "" {
		if e := r.typeEnt(fi, b.TypeExpr); e.k != peNone {
			return e
		}
	}
	if b.FromCall >= 0 {
		if e := r.callResult(fi, b.FromCall); e.k != peNone {
			return e
		}
	}
	if b.FromParam >= 0 && fnIdx >= 0 {
		return r.paramType(fi, fnIdx, b.FromParam)
	}
	return pyNone
}

func (r *pyRes) paramType(fi, fnIdx, p int) pyEnt {
	fn := r.pfs[fi].f.Funcs[fnIdx]
	if p < len(fn.ParamTypes) && fn.ParamTypes[p] != "" {
		if e := r.typeEnt(fi, fn.ParamTypes[p]); e.k != peNone {
			return e
		}
	}
	if p < len(fn.ParamDefaults) {
		d := strings.ReplaceAll(fn.ParamDefaults[p], " ", "")
		if strings.HasPrefix(d, "Depends(") && strings.HasSuffix(d, ")") {
			arg := splitTop(d[len("Depends("):len(d)-1], ',')[0]
			if arg != "" && !strings.ContainsAny(arg, "()=") {
				e := r.evalPath(pyCtx{fi, -1}, strings.Split(arg, "."))
				if e.k == peFn {
					return r.asInstance(e)
				}
			}
		}
	}
	return pyNone
}

// ---------------------------------------------------------------- classes

func (r *pyRes) classOfFn(fi, fnIdx int) int {
	if fnIdx < 0 {
		return -1
	}
	fn := r.pfs[fi].f.Funcs[fnIdx]
	if fn.Class == "" {
		return -1
	}
	if cs := r.pfs[fi].classes[fn.Class]; len(cs) == 1 {
		return cs[0]
	}
	return -1
}

func (r *pyRes) baseEnt(fi int, base string) pyEnt {
	b := strings.NewReplacer(" ", "").Replace(base)
	if i := strings.IndexByte(b, '['); i >= 0 {
		b = b[:i]
	}
	if b == "" || strings.ContainsAny(b, "=()") {
		return pyNone
	}
	e := r.evalPath(pyCtx{fi, -1}, strings.Split(b, "."))
	if e.k == peClass {
		return e
	}
	if e.k == peExt {
		return e
	}
	return pyNone
}

func (r *pyRes) buildAncestors() {
	for fi, pf := range r.pfs {
		if pf == nil {
			continue
		}
		for ci := range pf.f.Classes {
			self := ClassRef{fi, ci}
			var chain []ClassRef
			var ext []string
			seen := map[ClassRef]bool{self: true}
			queue := []ClassRef{self}
			for len(queue) > 0 {
				cur := queue[0]
				queue = queue[1:]
				cpf := r.pfs[cur.File]
				for _, b := range cpf.f.Classes[cur.Class].Bases {
					e := r.baseEnt(cur.File, b)
					switch e.k {
					case peClass:
						ref := ClassRef{e.file, e.cls}
						if !seen[ref] {
							seen[ref] = true
							chain = append(chain, ref)
							queue = append(queue, ref)
						}
					default:
						n := strings.NewReplacer(" ", "").Replace(b)
						if n != "object" && !strings.ContainsAny(n, "=") {
							ext = append(ext, n)
						}
					}
				}
			}
			if len(chain) > 0 {
				r.out.Ancestors[self] = chain
				r.anc[self] = chain
			}
			if len(ext) > 0 {
				sort.Strings(ext)
				w := 0
				for i, s := range ext {
					if i == 0 || s != ext[w-1] {
						ext[w] = s
						w++
					}
				}
				r.out.ExternalBases[self] = ext[:w]
			}
		}
	}
}

func (r *pyRes) methodsNamed(c ClassRef, name string) []int {
	pf := r.pfs[c.File]
	var out []int
	for _, m := range pf.f.Classes[c.Class].Methods {
		if m >= 0 && m < len(pf.f.Funcs) && pf.f.Funcs[m].Name == name {
			out = append(out, m)
		}
	}
	return out
}

// findMethod finds the one method `name` reachable from c. skipSelf starts
// the search at the ancestors (super()).
func (r *pyRes) findMethod(c ClassRef, name string, skipSelf bool) (FuncRef, bool) {
	chain := r.anc[c]
	linear := len(r.pfs[c.File].f.Classes[c.Class].Bases) <= 1
	for _, a := range chain {
		if len(r.pfs[a.File].f.Classes[a.Class].Bases) > 1 {
			linear = false
		}
	}
	var all []ClassRef
	if !skipSelf {
		all = append(all, c)
	}
	all = append(all, chain...)
	var definers []FuncRef
	for _, k := range all {
		ms := r.methodsNamed(k, name)
		if len(ms) > 1 {
			return FuncRef{}, false
		}
		if len(ms) == 1 {
			definers = append(definers, FuncRef{k.File, ms[0]})
		}
	}
	if len(definers) == 0 {
		return FuncRef{}, false
	}
	if !skipSelf {
		if own := r.methodsNamed(c, name); len(own) == 1 {
			return FuncRef{c.File, own[0]}, true // own definition wins
		}
	}
	if linear {
		return definers[0], true
	}
	if len(definers) == 1 {
		return definers[0], true
	}
	return FuncRef{}, false
}

// fieldType returns the instance type of attribute `name` on instances of c.
func (r *pyRes) fieldType(c ClassRef, name string) pyEnt {
	chain := append([]ClassRef{c}, r.anc[c]...)
	for _, k := range chain {
		pf := r.pfs[k.File]
		cls := pf.f.Classes[k.Class]
		var got pyEnt
		n := 0
		visit := func(b Binding, fnIdx int) bool {
			if b.Name != name {
				return true
			}
			e := r.bindingEnt(k.File, b, fnIdx)
			if e.k == peNone || (n > 0 && !sameEnt(e, got)) {
				got = pyNone
				n = -1
				return false
			}
			got = e
			n++
			return true
		}
		for _, b := range cls.Fields {
			if !visit(b, -1) {
				return pyNone
			}
		}
		for _, m := range cls.Methods {
			if m < 0 || m >= len(pf.f.Funcs) {
				continue
			}
			for _, b := range pf.f.Funcs[m].ThisFields {
				if !visit(b, m) {
					return pyNone
				}
			}
		}
		if n > 0 {
			return got
		}
	}
	return pyNone
}

// ------------------------------------------------------------- expression

func (r *pyRes) shadowed(ctx pyCtx, name string) (shadow bool, e pyEnt) {
	if ctx.fn < 0 {
		return false, pyNone
	}
	pf := r.pfs[ctx.fi]
	fn := pf.f.Funcs[ctx.fn]
	for i, p := range fn.Params {
		if p != name {
			continue
		}
		if i == 0 && fn.Class != "" && !fn.Static {
			c := r.classOfFn(ctx.fi, ctx.fn)
			if c < 0 {
				return true, pyNone
			}
			if fn.ClassMethod {
				return true, pyEnt{k: peClass, file: ctx.fi, cls: c, fn: -1}
			}
			return true, pyEnt{k: peInst, file: ctx.fi, cls: c, fn: -1}
		}
		return true, r.paramType(ctx.fi, ctx.fn, i)
	}
	var got pyEnt
	n := 0
	for _, b := range fn.Locals {
		if b.Name != name {
			continue
		}
		e := r.bindingEnt(ctx.fi, b, ctx.fn)
		if e.k == peNone || (n > 0 && !sameEnt(e, got)) {
			return true, pyNone
		}
		got = e
		n++
	}
	if n > 0 {
		return true, got
	}
	return false, pyNone
}

func (r *pyRes) evalPath(ctx pyCtx, segs []string) pyEnt {
	if len(segs) == 0 || segs[0] == "" {
		return pyNone
	}
	var cur pyEnt
	rest := segs
	if sh, e := r.shadowed(ctx, segs[0]); sh {
		cur, rest = e, segs[1:]
	} else {
		pf := r.pfs[ctx.fi]
		matched := false
		// dotted import locals (`import a.b` with Local "a.b")
		for k := len(segs); k >= 2 && !matched; k-- {
			nm := strings.Join(segs[:k], ".")
			if is := pf.imports[nm]; len(is) == 1 {
				cur = r.resolveImport(pf, pf.f.Imports[is[0]], 0)
				rest, matched = segs[k:], true
			}
		}
		if !matched {
			cur = r.lookupDepth(ctx.fi, segs[0], 0)
			rest = segs[1:]
			if cur.k == peNone && pyBuiltins[segs[0]] {
				cur = pyEnt{k: peExt, file: -1, cls: -1, fn: -1}
			}
		}
	}
	for _, s := range rest {
		switch cur.k {
		case peMod:
			cur = r.memberOf(cur, s)
		case peInst:
			cur = r.fieldType(ClassRef{cur.file, cur.cls}, s)
		case peExt:
		default:
			return pyNone
		}
	}
	return cur
}

// -------------------------------------------------------------- decorators

func pyDecoratorOK(decs []string) bool {
	for _, d := range decs {
		d = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if i := strings.IndexByte(d, '('); i >= 0 {
			d = d[:i]
		}
		d = strings.ReplaceAll(d, " ", "")
		if pyPreserving[d] {
			continue
		}
		if i := strings.LastIndexByte(d, '.'); i > 0 && pyRouteVerbs[d[i+1:]] {
			continue
		}
		return false
	}
	return true
}

func pyArityOK(fn Func, c CallSite, shift int) bool {
	if fn.Variadic {
		return true
	}
	if len(c.Args) > len(fn.Params)-shift {
		return false
	}
	for _, k := range c.KwNames {
		found := false
		for _, p := range fn.Params {
			if p == k {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ------------------------------------------------------------------ calls

func (r *pyRes) resolved(cr CallRef) bool {
	if _, ok := r.out.Targets[cr]; ok {
		return true
	}
	if r.out.External[cr] {
		return true
	}
	_, ok := r.out.NewOf[cr]
	return ok
}

// resolveCall tries one call; it reports whether something new was recorded.
func (r *pyRes) resolveCall(pf *pyFile, ci int) bool {
	cr := CallRef{pf.idx, ci}
	if r.resolved(cr) {
		return false
	}
	c := pf.f.Calls[ci]
	ctx := pyCtx{pf.idx, c.Func}
	if c.Name == "" {
		return false
	}
	if c.Recv == "" {
		if sh, _ := r.shadowed(ctx, c.Name); sh {
			return false
		}
		e := r.lookupDepth(pf.idx, c.Name, 0)
		if e.k == peNone {
			if pyBuiltins[c.Name] {
				r.out.External[cr] = true
				return true
			}
			return false
		}
		return r.applyEntity(cr, c, e)
	}
	var recv pyEnt
	switch {
	case strings.HasPrefix(c.Recv, "super("):
		cls := r.classOfFn(pf.idx, c.Func)
		if cls < 0 {
			return false
		}
		recv = pyEnt{k: peSuper, file: pf.idx, cls: cls, fn: -1}
	case c.RecvCall >= 0 && strings.HasSuffix(c.Recv, ")"):
		recv = r.callResult(pf.idx, c.RecvCall)
	default:
		recv = r.evalPath(ctx, strings.Split(c.Recv, "."))
	}
	switch recv.k {
	case peExt:
		r.out.External[cr] = true
		return true
	case peMod:
		e := r.memberOf(recv, c.Name)
		if e.k == peNone {
			return false
		}
		return r.applyEntity(cr, c, e)
	case peClass:
		return r.applyMethod(cr, c, ClassRef{recv.file, recv.cls}, false, false)
	case peInst:
		return r.applyMethod(cr, c, ClassRef{recv.file, recv.cls}, true, false)
	case peSuper:
		return r.applyMethod(cr, c, ClassRef{recv.file, recv.cls}, true, true)
	}
	return false
}

func (r *pyRes) applyEntity(cr CallRef, c CallSite, e pyEnt) bool {
	switch e.k {
	case peExt:
		r.out.External[cr] = true
		return true
	case peFn:
		fn := r.pfs[e.file].f.Funcs[e.fn]
		if !pyDecoratorOK(fn.Decorators) || !pyArityOK(fn, c, 0) {
			return false
		}
		r.out.Targets[cr] = []FuncRef{{e.file, e.fn}}
		r.out.ArgShift[cr] = 0
		return true
	case peClass:
		cls := ClassRef{e.file, e.cls}
		if init, ok := r.findMethod(cls, "__init__", false); ok {
			fn := r.pfs[init.File].f.Funcs[init.Func]
			if !pyDecoratorOK(fn.Decorators) || !pyArityOK(fn, c, 1) {
				return false
			}
			r.out.NewOf[cr] = cls
			r.out.Targets[cr] = []FuncRef{init}
			r.out.ArgShift[cr] = 1
			return true
		}
		r.out.NewOf[cr] = cls
		return true
	}
	return false
}

func (r *pyRes) applyMethod(cr CallRef, c CallSite, cls ClassRef, viaInst, super bool) bool {
	m, ok := r.findMethod(cls, c.Name, super)
	if !ok {
		return false
	}
	fn := r.pfs[m.File].f.Funcs[m.Func]
	if !pyDecoratorOK(fn.Decorators) {
		return false
	}
	shift := 0
	switch {
	case fn.Static:
		shift = 0
	case fn.ClassMethod:
		shift = 1
	case viaInst:
		shift = 1
	}
	if !pyArityOK(fn, c, shift) {
		return false
	}
	r.out.Targets[cr] = []FuncRef{m}
	r.out.ArgShift[cr] = shift
	return true
}
