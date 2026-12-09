package taint

import (
	"regexp"
	"sort"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// maxDepSet caps the Params and Calls sets of one Dep; overflow sets Weak.
const maxDepSet = 32

// ExtractFacts turns one file's IR into the symbolic facts the cross-file
// solver works on (see internal/xfile). It returns nil for languages other
// than Python, JavaScript, TypeScript and Java. The facts never guess: a value
// whose origin cannot be named is simply left out of the Dep.
func ExtractFacts(file *ir.IRFile, rel string, symbols symboltable.SymbolTable) *xfile.FileFacts {
	if file == nil || file.Root == nil {
		return nil
	}
	switch file.Language {
	case core.LangPython, core.LangJavaScript, core.LangTypeScript, core.LangJava:
	default:
		return nil
	}
	e := &extractor{
		file:    file,
		rel:     rel,
		lang:    file.Language,
		symbols: symbols,
		cat:     append(append([]Sanitizer(nil), byLang[file.Language]...), schemaEntries(file)...),
		hasCall: map[*ir.IRNode]bool{},
		callIdx: map[*ir.IRNode]int{},
		fnIdx:   map[*ir.IRNode]int{},
		clsIdx:  map[*ir.IRNode]int{},
		facts:   &xfile.FileFacts{Path: rel, Lang: file.Language},
	}
	e.pats = patternsFor(file.Language)
	e.fw = frameworkSeeding(file)
	e.sources = append([]*regexp.Regexp(nil), e.pats.Sources...)
	if e.fw != nil {
		e.sources = append(e.sources, e.fw.sources...)
	}
	e.sources = append(e.sources, mediumSources(file)...)
	pats := e.pats
	pats.Sources = e.sources
	e.summaries, e.defCount = buildSummaries(file, pats)
	e.constTables = moduleConstTables(file)
	e.run()
	e.facts.Finalize()
	return e.facts
}

type scope struct {
	env    map[string]xfile.Dep
	parent *scope
	isFn   bool
}

type funcCtx struct {
	idx     int
	node    *ir.IRNode
	sc      *scope
	params  map[string]int
	ret     xfile.Dep
	retSet  bool
	retType string
	retTyp  bool // every return so far is a class construction of retType
	// WP7b (Java): handler is a request handler method; dto marks parameters
	// that are validated DTOs, so a member read of one may be proved clean.
	handler bool
	dto     map[int]bool
	locals  []xfile.Binding
	this    []xfile.Binding
}

type extractor struct {
	file        *ir.IRFile
	rel         string
	lang        core.Language
	symbols     symboltable.SymbolTable
	pats        languagePatterns
	sources     []*regexp.Regexp
	cat         []Sanitizer
	fw          *fwSeeding
	summaries   map[string]functionSummary
	defCount    map[string]int
	constTables map[string]bool
	facts       *xfile.FileFacts

	fnNodes  []*ir.IRNode
	fnIdx    map[*ir.IRNode]int
	clsNodes []*ir.IRNode
	clsIdx   map[*ir.IRNode]int
	hasCall  map[*ir.IRNode]bool
	callIdx  map[*ir.IRNode]int

	module      *scope
	moduleBinds []xfile.Binding
	fnScopes    []*scope
	cur         *funcCtx
	curCls      int // index into facts.Classes while walking a class body, else -1
}

// ---------------------------------------------------------------- Dep algebra

func unionInts(a, b []int) []int {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(a)+len(b))
	var out []int
	for _, v := range a {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range b {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

func unionSan(a, b *xfile.SanDep) *xfile.SanDep {
	switch {
	case a == nil && b == nil:
		return nil
	case a == nil:
		c := *b
		return &c
	case b == nil:
		c := *a
		return &c
	}
	return &xfile.SanDep{
		Kinds:  a.Kinds & b.Kinds,
		Source: a.Source || b.Source,
		Weak:   a.Weak || b.Weak,
		Params: unionInts(a.Params, b.Params),
		Calls:  unionInts(a.Calls, b.Calls),
	}
}

// unionDep joins two Deps: Source and Weak OR, Params and Calls union, the
// sanitizer part merges with kind intersection, Const only when both are.
func unionDep(a, b xfile.Dep) xfile.Dep {
	out := xfile.Dep{
		Const:  a.Const && b.Const,
		Source: a.Source || b.Source,
		Weak:   a.Weak || b.Weak,
		Params: unionInts(a.Params, b.Params),
		Calls:  unionInts(a.Calls, b.Calls),
		San:    unionSan(a.San, b.San),
	}
	if len(out.Params) > maxDepSet {
		out.Params = out.Params[:maxDepSet]
		out.Weak = true
	}
	if len(out.Calls) > maxDepSet {
		out.Calls = out.Calls[:maxDepSet]
		out.Weak = true
	}
	return out
}

func depIsEmpty(d xfile.Dep) bool {
	return !d.Const && !d.Source && !d.Weak && len(d.Params) == 0 && len(d.Calls) == 0 && d.San == nil
}

// ------------------------------------------------------------ small IR helpers

func isToken(n *ir.IRNode) bool { return n.Kind == ir.NodeKindUnknown && len(n.Children) == 0 }

func (e *extractor) callHas(n *ir.IRNode) bool {
	if v, ok := e.hasCall[n]; ok {
		return v
	}
	v := n.Kind == ir.NodeKindCall
	if !v {
		for _, c := range n.Children {
			if e.callHas(c) {
				v = true
				break
			}
		}
	}
	e.hasCall[n] = v
	return v
}

func str(n *ir.IRNode, key string) string {
	s, _ := n.Attrs[key].(string)
	return s
}

func strs(n *ir.IRNode, key string) []string {
	s, _ := n.Attrs[key].([]string)
	return s
}

func alignStrings(in []string, n int) []string {
	out := make([]string, n)
	copy(out, in)
	return out
}

// blankParens drops everything between balanced parentheses: a(b(c)).d() ->
// a().d(). Used so a call's arguments are never matched as source text.
func blankParens(s string) string {
	var b strings.Builder
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '(':
			if depth == 0 {
				b.WriteByte(c)
			}
			depth++
		case c == ')':
			if depth > 0 {
				depth--
			}
			if depth == 0 {
				b.WriteByte(c)
			}
		case depth == 0:
			b.WriteByte(c)
		}
	}
	return b.String()
}

var newKeyword = regexp.MustCompile(`\bnew\s+`)

// compact removes whitespace, keeping one space after the `new` keyword.
func compact(s string) string {
	s = newKeyword.ReplaceAllString(s, "new\x00")
	s = strings.Join(strings.Fields(s), "")
	return strings.ReplaceAll(s, "new\x00", "new ")
}

func splitCallee(callee string) (recv, name string) {
	i := strings.LastIndex(callee, ".")
	if i < 0 {
		return "", callee
	}
	return callee[:i], callee[i+1:]
}

func upperFirst(s string) bool { return s != "" && s[0] >= 'A' && s[0] <= 'Z' }

var simpleNames = regexp.MustCompile(`^[A-Za-z_$][\w$]*(\s*,\s*[A-Za-z_$][\w$]*)*$`)
var thisField = regexp.MustCompile(`^(?:self|this)\.([A-Za-z_$][\w$]*)$`)

// ------------------------------------------------------------------ scopes

func (e *extractor) lookup(name string) (xfile.Dep, bool) {
	if e.cur == nil {
		d, ok := e.module.env[name]
		return d, ok
	}
	for s := e.cur.sc; s != nil; s = s.parent {
		if d, ok := s.env[name]; ok {
			if s != e.cur.sc && s.isFn {
				// A closure sees the enclosing function's final value; its parameter
				// indices mean nothing here, so they degrade to weak.
				if len(d.Params) > 0 {
					d.Params = nil
					d.Weak = true
				}
				if d.San != nil && len(d.San.Params) > 0 {
					c := *d.San
					c.Params = nil
					c.Weak = true
					d.San = &c
				}
			}
			return d, true
		}
	}
	return xfile.Dep{}, false
}

func (e *extractor) setEnv(name string, d xfile.Dep, union bool) {
	env := e.module.env
	if e.cur != nil {
		env = e.cur.sc.env
	}
	if old, ok := env[name]; ok && union {
		d = unionDep(old, d)
	}
	env[name] = d
}

// ----------------------------------------------------------------- the driver

func (e *extractor) run() {
	f := e.facts
	root := e.file.Root
	e.curCls = -1
	e.module = &scope{env: map[string]xfile.Dep{}}

	if pk := str(root, "package_name"); pk != "" {
		f.Package = pk
	} else if e.lang == core.LangJava {
		f.Package = javaPackageFallback(root)
	}
	for _, h := range e.file.Frameworks {
		f.HighFrameworks = append(f.HighFrameworks, h.Name)
	}
	for _, s := range strs(root, "exports") {
		p := strings.SplitN(s, "|", 3)
		for len(p) < 3 {
			p = append(p, "")
		}
		f.Exports = append(f.Exports, xfile.Export{Name: p[0], Local: p[1], From: p[2]})
	}
	if v, ok := root.Attrs["all_names"].([]string); ok {
		f.HasAll = true
		f.AllNames = append(f.AllNames, v...)
	}

	e.collectImports()
	e.collectDefs()
	e.fnScopes = make([]*scope, len(e.fnNodes))

	// Module level first: its environment backs every function's free names.
	e.stmt(root, false)
	f.ModuleBindings = append(f.ModuleBindings, e.moduleBinds...)

	for i, n := range e.fnNodes {
		e.processFunc(i, n)
	}
	e.finishClasses()
	e.collectValueRefs()
	e.detectDynamic()
}

// moduleBinds collects module-level bindings during the module walk.
func (e *extractor) addModuleBinding(b xfile.Binding) {
	e.moduleBinds = append(e.moduleBinds, b)
}

// ---------------------------------------------------------------- imports

func (e *extractor) collectImports() {
	ir.Walk(e.file.Root, func(n *ir.IRNode) bool {
		kind := str(n, "import_kind")
		binds := strs(n, "import_bindings")
		switch {
		case n.Kind == ir.NodeKindImport || (kind == "require" && n.Kind == ir.NodeKindAssignment):
		default:
			return true
		}
		if len(binds) == 0 && e.lang == core.LangJava && n.Kind == ir.NodeKindImport {
			kind, binds = javaImportFallback(n)
		}
		for _, b := range binds {
			p := strings.SplitN(b, "|", 3)
			for len(p) < 3 {
				p = append(p, "")
			}
			e.facts.Imports = append(e.facts.Imports, xfile.Import{Local: p[0], Imported: p[1], Source: p[2], Kind: kind, Line: n.Location.StartLine})
		}
		return true
	})
}

func javaPackageFallback(root *ir.IRNode) string {
	for _, c := range root.Children {
		if len(c.Children) > 0 && c.Children[0].Text == "package" {
			var b strings.Builder
			for _, d := range c.Children[1:] {
				if d.Text == ";" && len(d.Children) == 0 {
					continue
				}
				b.WriteString(leafText(d))
			}
			return b.String()
		}
	}
	return ""
}

func javaImportFallback(n *ir.IRNode) (string, []string) {
	var b strings.Builder
	static := false
	for i, c := range n.Children {
		if i == 0 {
			continue
		}
		if c.Text == "static" && len(c.Children) == 0 {
			static = true
			continue
		}
		if c.Text == ";" && len(c.Children) == 0 {
			continue
		}
		b.WriteString(leafText(c))
	}
	path := b.String()
	if path == "" {
		return "", nil
	}
	if strings.HasSuffix(path, ".*") {
		k := "ondemand"
		if static {
			k = "static-ondemand"
		}
		return k, []string{"*|*|" + strings.TrimSuffix(path, ".*")}
	}
	simple := path
	if i := strings.LastIndex(path, "."); i >= 0 {
		simple = path[i+1:]
	}
	k := "single"
	if static {
		k = "static"
	}
	return k, []string{simple + "|" + simple + "|" + path}
}

// ------------------------------------------------------ functions and classes

func fnName(n *ir.IRNode) string {
	if v := str(n, "function_name"); v != "" {
		return v
	}
	if v := str(n, "method_name"); v != "" {
		return v
	}
	for _, c := range n.Children {
		if c.Kind == ir.NodeKindIdentifier && c.Text != "" {
			return c.Text
		}
	}
	return ""
}

func clsName(n *ir.IRNode) string {
	if v := str(n, "class_name"); v != "" {
		return v
	}
	for _, c := range n.Children {
		if c.Kind == ir.NodeKindIdentifier && c.Text != "" {
			return c.Text
		}
	}
	return ""
}

var protoMethod = regexp.MustCompile(`^([A-Za-z_$][\w$]*)\.prototype\.([A-Za-z_$][\w$]*)$`)

// nearestScopeAncestor returns the closest enclosing function or class node.
func nearestScopeAncestor(n *ir.IRNode) *ir.IRNode {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Kind == ir.NodeKindFunction || p.Kind == ir.NodeKindClass {
			return p
		}
	}
	return nil
}

func (e *extractor) collectDefs() {
	ir.Walk(e.file.Root, func(n *ir.IRNode) bool {
		switch n.Kind {
		case ir.NodeKindFunction:
			e.fnIdx[n] = len(e.fnNodes)
			e.fnNodes = append(e.fnNodes, n)
		case ir.NodeKindClass:
			e.clsIdx[n] = len(e.clsNodes)
			e.clsNodes = append(e.clsNodes, n)
		}
		return true
	})
	// Classes first so a function can name its class.
	for _, n := range e.clsNodes {
		name := clsName(n)
		c := xfile.Class{
			ID:         e.rel + "::" + name,
			Key:        xfile.NodeKey(n.Location),
			Name:       name,
			Bases:      append([]string(nil), strs(n, "bases")...),
			Implements: append([]string(nil), strs(n, "implements")...),
		}
		if v, ok := n.Attrs["is_interface"].(bool); ok {
			c.Interface = v
		}
		if e.lang == core.LangJava {
			e.javaClassFallback(n, &c)
			classFacts(n, &c)
		}
		for _, ft := range strs(n, "field_types") {
			p := strings.SplitN(ft, "|", 3)
			for len(p) < 3 {
				p = append(p, "")
			}
			te := p[1]
			if te == "" {
				te = p[2]
			}
			c.Fields = append(c.Fields, xfile.Binding{Name: p[0], TypeExpr: te, FromCall: -1, FromParam: -1})
		}
		e.facts.Classes = append(e.facts.Classes, c)
	}
	// JS constructor functions: functions that assign `this.m = <function>`.
	ctorOf := map[*ir.IRNode]string{} // function node -> class name it belongs to
	ctorNode := map[string]*ir.IRNode{}
	byName := map[string]*ir.IRNode{}
	for _, n := range e.fnNodes {
		if nearestScopeAncestor(n) == nil {
			if nm := fnName(n); nm != "" {
				byName[nm] = n
			}
		}
	}
	if e.lang == core.LangJavaScript || e.lang == core.LangTypeScript {
		for _, n := range e.fnNodes {
			at := str(n, "assigned_to")
			if at == "" {
				continue
			}
			if m := thisField.FindStringSubmatch(at); m != nil && !strings.HasPrefix(at, "self.") {
				if p := nearestScopeAncestor(n); p != nil && p.Kind == ir.NodeKindFunction && nearestScopeAncestor(p) == nil {
					if nm := fnName(p); nm != "" {
						ctorOf[n] = nm
						ctorNode[nm] = p
					}
				}
			} else if m := protoMethod.FindStringSubmatch(at); m != nil {
				if cn, ok := byName[m[1]]; ok {
					ctorOf[n] = m[1]
					ctorNode[m[1]] = cn
				}
			}
		}
		names := make([]string, 0, len(ctorNode))
		for k := range ctorNode {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, nm := range names {
			n := ctorNode[nm]
			e.clsIdx[n] = -1 // not a class_def; recorded below
			e.facts.Classes = append(e.facts.Classes, xfile.Class{
				ID: e.rel + "::" + nm, Key: xfile.NodeKey(n.Location), Name: nm, CtorFunc: true,
			})
			delete(e.clsIdx, n)
		}
	}
	for i, n := range e.fnNodes {
		name := fnName(n)
		if name == "" {
			name = "<anonymous>"
		}
		class := ""
		var classNode *ir.IRNode
		if p := nearestScopeAncestor(n); p != nil && p.Kind == ir.NodeKindClass {
			class = clsName(p)
			classNode = p
		}
		if cn, ok := ctorOf[n]; ok {
			class = cn
			classNode = nil
			if at := str(n, "assigned_to"); protoMethod.MatchString(at) || thisField.MatchString(at) {
				name = at[strings.LastIndex(at, ".")+1:]
			}
		}
		params := append([]string(nil), strs(n, "parameters")...)
		fn := xfile.Func{
			Key:           xfile.NodeKey(n.Location),
			Name:          name,
			Class:         class,
			Params:        params,
			ParamTypes:    alignStrings(strs(n, "param_types"), len(params)),
			ParamDefaults: alignStrings(strs(n, "param_defaults"), len(params)),
			Decorators:    append([]string(nil), strs(n, "decorators")...),
			Line:          n.Location.StartLine,
		}
		id := e.rel + "::"
		if class != "" {
			id += class + "."
		}
		id += name
		if e.lang == core.LangJava {
			id += "/" + itoa(len(params))
		}
		fn.ID = id
		mods := strs(n, "modifiers")
		if len(mods) == 0 {
			mods = headerTokens(n)
		}
		for _, m := range mods {
			if m == "static" {
				fn.Static = true
			}
		}
		for _, d := range fn.Decorators {
			switch d {
			case "staticmethod":
				fn.Static = true
			case "classmethod":
				fn.ClassMethod = true
			}
		}
		fn.Variadic = isVariadic(n)
		fn.Entry = make([]xfile.Level, len(params))
		e.facts.Funcs = append(e.facts.Funcs, fn)
		// Attach to its class.
		if classNode != nil {
			if ci, ok := e.clsIdx[classNode]; ok {
				e.facts.Classes[ci].Methods = append(e.facts.Classes[ci].Methods, i)
			}
		} else if class != "" {
			for ci := range e.facts.Classes {
				if e.facts.Classes[ci].CtorFunc && e.facts.Classes[ci].Name == class {
					e.facts.Classes[ci].Methods = append(e.facts.Classes[ci].Methods, i)
				}
			}
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func isParamList(c *ir.IRNode) bool {
	return c.Kind == ir.NodeKindUnknown && len(c.Children) > 0 && c.Children[0].Text == "(" && len(c.Children[0].Children) == 0
}

// headerTokens returns the leaf tokens of a function's children that precede
// its parameter list (modifiers such as `static`).
func headerTokens(fn *ir.IRNode) []string {
	var out []string
	for _, c := range fn.Children {
		if isParamList(c) {
			break
		}
		if len(c.Children) == 0 {
			out = append(out, c.Text)
			continue
		}
		for _, d := range ir.Descendants(c) {
			if len(d.Children) == 0 {
				out = append(out, d.Text)
			}
		}
	}
	return out
}

// isVariadic reports a rest/varargs/splat parameter.
func isVariadic(fn *ir.IRNode) bool {
	if v, ok := fn.Attrs["param_varargs"].(bool); ok && v {
		return true
	}
	for _, c := range fn.Children {
		if !isParamList(c) {
			continue
		}
		for _, d := range ir.Descendants(c) {
			if len(d.Children) == 0 && (d.Text == "*" || d.Text == "**" || d.Text == "...") {
				return true
			}
		}
	}
	return false
}

// javaClassFallback fills bases, implements and the interface flag from the
// tree when the builder did not record them.
func (e *extractor) javaClassFallback(n *ir.IRNode, c *xfile.Class) {
	_, hasBases := n.Attrs["bases"]
	_, hasImpl := n.Attrs["implements"]
	for _, ch := range n.Children {
		if len(ch.Children) == 0 && ch.Text == "interface" {
			c.Interface = true
		}
		if len(ch.Children) == 0 || ch.Children[0].Text != "extends" && ch.Children[0].Text != "implements" {
			continue
		}
		kw := ch.Children[0].Text
		var names []string
		for _, d := range ir.Descendants(ch) {
			if d.Kind == ir.NodeKindIdentifier && d.Text != "" {
				names = append(names, d.Text)
			}
		}
		if kw == "extends" && !hasBases {
			c.Bases = append(c.Bases, names...)
		}
		if kw == "implements" && !hasImpl {
			c.Implements = append(c.Implements, names...)
		}
	}
}

func (e *extractor) finishClasses() {
	for i := range e.facts.Classes {
		c := &e.facts.Classes[i]
		sort.Ints(c.Methods)
	}
}

// ------------------------------------------------------------- the function

func (e *extractor) processFunc(i int, n *ir.IRNode) {
	f := &e.facts.Funcs[i]
	parent := e.module
	if p := nearestFuncAncestor(n); p != nil {
		if pi, ok := e.fnIdx[p]; ok && pi < i && e.fnScopes[pi] != nil {
			parent = e.fnScopes[pi]
		}
	}
	ctx := &funcCtx{idx: i, node: n, params: map[string]int{}, retTyp: true}
	ctx.sc = &scope{env: map[string]xfile.Dep{}, parent: parent, isFn: true}
	strong := map[string]bool{}
	weakP := map[string]bool{}
	if e.fw != nil {
		for _, ent := range e.fw.entries {
			s, w := ent.entries.ParamsSplit(n)
			for _, p := range s {
				strong[p] = true
			}
			for _, p := range w {
				weakP[p] = true
			}
		}
	}
	if e.lang == core.LangJava {
		ctx.handler = isHandlerMethod(n)
	}
	for pi, p := range f.Params {
		if p == "" || p == "_" {
			continue
		}
		ctx.params[p] = pi
		if ctx.handler {
			if _, ok := validatedDTOParam(n, pi); ok {
				if ctx.dto == nil {
					ctx.dto = map[int]bool{}
				}
				ctx.dto[pi] = true
			}
		}
		switch {
		case e.lang == core.LangJava && paramConstrained(n, pi) && !rebound(n, p):
			// WP7b: a safe @Pattern or numeric constraint bounds the value.
			ctx.sc.env[p] = xfile.Dep{Const: true}
		case strong[p]:
			f.Entry[pi] = xfile.Strong
			ctx.sc.env[p] = xfile.Dep{Source: true}
		case weakP[p]:
			f.Entry[pi] = xfile.Weak
			ctx.sc.env[p] = xfile.Dep{Weak: true}
		default:
			ctx.sc.env[p] = xfile.Dep{Params: []int{pi}}
		}
	}
	e.fnScopes[i] = ctx.sc
	e.cur = ctx
	savedCls := e.curCls
	e.curCls = -1

	arrowBody := -1
	for k, c := range n.Children {
		if len(c.Children) == 0 && c.Text == "=>" && k+1 < len(n.Children) {
			arrowBody = k + 1
		}
	}
	for k, c := range n.Children {
		if isParamList(c) || c.Kind == ir.NodeKindIdentifier {
			continue
		}
		if k == arrowBody && c.Kind != ir.NodeKindBlock && !(c.Kind == ir.NodeKindUnknown && len(c.Children) > 0 && c.Children[0].Text == "{") {
			e.recordReturn(c)
			continue
		}
		e.stmt(c, false)
	}
	// TS constructor parameter properties.
	mods := strs(n, "param_modifiers")
	for pi, m := range mods {
		if pi >= len(f.Params) || strings.TrimSpace(m) == "" {
			continue
		}
		b := xfile.Binding{Name: f.Params[pi], TypeExpr: f.ParamTypes[pi], FromCall: -1, FromParam: pi}
		ctx.this = append(ctx.this, b)
		if f.Class != "" {
			for ci := range e.facts.Classes {
				if e.facts.Classes[ci].Name == f.Class && !e.facts.Classes[ci].CtorFunc {
					fb := b
					fb.FromParam = -1
					e.facts.Classes[ci].Fields = append(e.facts.Classes[ci].Fields, fb)
					break
				}
			}
		}
	}
	f.Ret = ctx.ret
	if ctx.retSet && ctx.retTyp && ctx.retType != "" {
		f.RetType = ctx.retType
	}
	f.Locals = ctx.locals
	f.ThisFields = ctx.this
	e.cur = nil
	e.curCls = savedCls
}

func nearestFuncAncestor(n *ir.IRNode) *ir.IRNode {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Kind == ir.NodeKindFunction {
			return p
		}
	}
	return nil
}

// -------------------------------------------------------------- statements

func (e *extractor) stmt(n *ir.IRNode, branch bool) {
	switch n.Kind {
	case ir.NodeKindFunction, ir.NodeKindDecorator:
		return
	case ir.NodeKindAssignment:
		e.assign(n, branch)
	case ir.NodeKindReturn:
		e.ret(n)
	case ir.NodeKindCall:
		e.dep(n, true)
	case ir.NodeKindIf, ir.NodeKindFor, ir.NodeKindWhile, ir.NodeKindTry, ir.NodeKindSwitch, ir.NodeKindSelect:
		for _, c := range n.Children {
			e.stmt(c, true)
		}
	case ir.NodeKindClass:
		saved := e.curCls
		if ci, ok := e.clsIdx[n]; ok {
			e.curCls = ci
		}
		for _, c := range n.Children {
			e.stmt(c, false)
		}
		e.curCls = saved
	default:
		for _, c := range n.Children {
			e.stmt(c, branch)
		}
	}
}

// typeOfRHS returns the class name an expression constructs, when its callee
// reads like a class (`new X(...)`, `Cls(...)`, `pkg.Cls(...)`).
func (e *extractor) typeOfCall(call *ir.IRNode) string {
	if call == nil || call.Kind != ir.NodeKindCall {
		return ""
	}
	callee, isNew, _ := e.calleeOf(call)
	if callee == "" {
		return ""
	}
	_, last := splitCallee(callee)
	if isNew || upperFirst(last) {
		return callee
	}
	return ""
}

func (e *extractor) assign(n *ir.IRNode, branch bool) {
	lhs := str(n, "lhs")
	_, hasRhs := n.Attrs["rhs"]
	inClass := e.cur == nil && e.curCls >= 0

	// Declared type: Python/TS annotation, or the Java type before the declarator.
	declType := str(n, "lhs_type")
	if declType == "" && e.lang == core.LangJava && n.Parent != nil {
		for k, sib := range n.Parent.Children {
			if sib == n && k > 0 {
				prev := n.Parent.Children[k-1]
				if prev.Kind == ir.NodeKindIdentifier || (prev.Kind == ir.NodeKindUnknown && len(prev.Children) > 0 && !isModifier(prev)) {
					declType = leafText(prev)
				}
			}
		}
	}

	if lhs == "" || len(n.Children) == 0 {
		return
	}
	if inClass && simpleNames.MatchString(lhs) && !strings.Contains(lhs, ",") {
		e.addClassField(lhs, declType, n)
	}
	if !hasRhs || len(n.Children) < 2 {
		return
	}
	rhsNode := n.Children[len(n.Children)-1]
	if rhsNode.Kind == ir.NodeKindFunction {
		return
	}
	d := e.dep(rhsNode, true)
	if inClass {
		return // class-body names are not module variables
	}
	aug, _ := n.Attrs["augmented"].(bool)

	if m := thisField.FindStringSubmatch(strings.TrimSpace(lhs)); m != nil {
		if e.cur != nil {
			e.cur.this = append(e.cur.this, e.bindingFor(m[1], declType, rhsNode))
		}
		return
	}
	if !simpleNames.MatchString(lhs) {
		// JS/TS destructuring (`const { a, b } = req.body`): each bound name
		// carries the right-hand side's dependence; no class binding is made.
		if t := strings.TrimSpace(lhs); len(t) > 1 && (t[0] == '{' || t[0] == '[') {
			for _, name := range taintTargetNames(lhs) {
				e.setEnv(name, d, branch || aug)
			}
		}
		return
	}
	names := lhsNames(lhs)
	for _, name := range names {
		e.setEnv(name, d, branch || aug)
	}
	if len(names) == 1 {
		b := e.bindingFor(names[0], declType, rhsNode)
		if e.cur != nil {
			e.cur.locals = append(e.cur.locals, b)
		} else {
			e.addModuleBinding(b)
		}
	}
}

func isModifier(n *ir.IRNode) bool {
	for _, d := range n.Children {
		switch d.Text {
		case "public", "private", "protected", "static", "final", "abstract", "synchronized", "transient", "volatile", "native":
			return true
		}
		if d.Kind == ir.NodeKindUnknown && d.Text == "" && len(d.Children) > 0 && d.Children[0].Text == "@" {
			return true
		}
	}
	return len(n.Children) > 0 && n.Children[0].Text == "@"
}

func (e *extractor) addClassField(name, declType string, n *ir.IRNode) {
	c := &e.facts.Classes[e.curCls]
	for _, f := range c.Fields {
		if f.Name == name {
			return
		}
	}
	te := declType
	if len(n.Children) >= 2 {
		if _, ok := n.Attrs["rhs"]; ok {
			if t := e.typeOfCall(n.Children[len(n.Children)-1]); t != "" && te == "" {
				te = t
			}
		}
	}
	c.Fields = append(c.Fields, xfile.Binding{Name: name, TypeExpr: te, FromCall: -1, FromParam: -1})
}

func (e *extractor) bindingFor(name, declType string, rhs *ir.IRNode) xfile.Binding {
	b := xfile.Binding{Name: name, TypeExpr: declType, FromCall: -1, FromParam: -1}
	if rhs.Kind == ir.NodeKindCall {
		if t := e.typeOfCall(rhs); t != "" && b.TypeExpr == "" {
			b.TypeExpr = t
		}
		if idx, ok := e.callIdx[rhs]; ok {
			b.FromCall = idx
		}
	} else if rhs.Kind == ir.NodeKindIdentifier && e.cur != nil {
		if pi, ok := e.cur.params[rhs.Text]; ok {
			b.FromParam = pi
		}
	}
	return b
}

func (e *extractor) ret(n *ir.IRNode) {
	if e.cur == nil {
		for _, c := range n.Children {
			if !isToken(c) {
				e.dep(c, true)
			}
		}
		return
	}
	var expr *ir.IRNode
	for _, c := range n.Children {
		if !isToken(c) {
			expr = c
			break
		}
	}
	e.recordReturn(expr)
}

func (e *extractor) recordReturn(expr *ir.IRNode) {
	ctx := e.cur
	if ctx == nil {
		return
	}
	var d xfile.Dep
	if expr == nil {
		d = xfile.Dep{Const: true}
		ctx.retTyp = false
	} else {
		d = e.dep(expr, true)
		t := ""
		if expr.Kind == ir.NodeKindCall {
			t = e.typeOfCall(expr)
		}
		switch {
		case t == "":
			ctx.retTyp = false
		case ctx.retType == "" || ctx.retType == t:
			ctx.retType = t
		default:
			ctx.retTyp = false
		}
	}
	if !ctx.retSet {
		ctx.ret = d
		ctx.retSet = true
	} else {
		ctx.ret = unionDep(ctx.ret, d)
	}
}

// -------------------------------------------------------------- expressions

// childrenDep folds the contributing children of n.
func (e *extractor) childrenDep(n *ir.IRNode, canMatch bool) (xfile.Dep, bool) {
	var acc xfile.Dep
	any := false
	for _, c := range n.Children {
		if isToken(c) {
			continue
		}
		d := e.dep(c, canMatch)
		if !any {
			acc, any = d, true
		} else {
			acc = unionDep(acc, d)
		}
	}
	return acc, any
}

// dep is the symbolic origin of the expression n. canMatch lets the node test
// its own (call-free) text against the source patterns.
func (e *extractor) dep(n *ir.IRNode, canMatch bool) xfile.Dep {
	if n == nil {
		return xfile.Dep{}
	}
	switch n.Kind {
	case ir.NodeKindCall:
		return e.callDep(n)
	case ir.NodeKindIdentifier:
		if d, ok := e.lookup(n.Text); ok {
			return d
		}
		return xfile.Dep{}
	case ir.NodeKindFunction:
		return xfile.Dep{}
	case ir.NodeKindLiteral:
		d, any := e.childrenDep(n, false)
		if !any {
			return xfile.Dep{Const: true}
		}
		return d
	}
	// A subtree with no call tests its own text once; one with a call lets its
	// call-free children test theirs.
	childCan := false
	if canMatch {
		if e.callHas(n) {
			childCan = true
		} else {
			text := leafText(n)
			if constTableLookup(text, e.constTables) {
				return xfile.Dep{Const: true}
			}
			if matchesAny(e.sources, text) {
				d, _ := e.childrenDepFor(n, false)
				d.Const = false
				d.Source = true
				return d
			}
		}
	}
	d, any := e.childrenDepFor(n, childCan)
	if !any {
		return xfile.Dep{}
	}
	return d
}

// childrenDepFor is childrenDep, except that an attribute reads only its base
// (the property name is not a variable).
func (e *extractor) childrenDepFor(n *ir.IRNode, canMatch bool) (xfile.Dep, bool) {
	if n.Kind == ir.NodeKindAttribute && len(n.Children) > 0 {
		return e.dep(n.Children[0], canMatch), true
	}
	return e.childrenDep(n, canMatch)
}

// calleeOf returns the compacted callee text of a call, whether it is a `new`
// expression, and the node that carries the callee.
func (e *extractor) calleeOf(call *ir.IRNode) (string, bool, *ir.IRNode) {
	if len(call.Children) == 0 {
		return "", false, nil
	}
	if src := str(call, "callee_src"); src != "" {
		return compact(src), false, call.Children[0]
	}
	c0 := call.Children[0]
	if len(c0.Children) == 0 && c0.Kind == ir.NodeKindUnknown && c0.Text == "new" && len(call.Children) > 1 {
		return compact(leafText(call.Children[1])), true, call.Children[1]
	}
	if e.lang == core.LangJava && c0.Kind == ir.NodeKindIdentifier {
		return compact(c0.Text), true, c0
	}
	return compact(leafText(c0)), false, c0
}

// callArgs lists a call's positional argument nodes, keyword arguments and
// whether any argument is a splat.
func callArgs(call *ir.IRNode, isNew bool) (pos, kw []*ir.IRNode, spread bool) {
	start := 1
	if isNew && len(call.Children) > 0 && call.Children[0].Text == "new" {
		start = 2
	}
	var visit func(c *ir.IRNode)
	visit = func(c *ir.IRNode) {
		if isToken(c) {
			return
		}
		if c.Kind == ir.NodeKindUnknown && len(c.Children) > 0 {
			switch c.Children[0].Text {
			case "*", "**", "...":
				if len(c.Children[0].Children) == 0 {
					spread = true
					return
				}
			}
		}
		if c.Kind == ir.NodeKindKeywordArg {
			kw = append(kw, c)
			return
		}
		pos = append(pos, c)
	}
	for i := start; i < len(call.Children); i++ {
		c := call.Children[i]
		if isParamList(c) {
			for _, a := range c.Children {
				visit(a)
			}
			continue
		}
		visit(c)
	}
	return
}

func receiverCall(callee *ir.IRNode) *ir.IRNode {
	n := callee
	for n != nil && n.Kind == ir.NodeKindAttribute && len(n.Children) > 0 {
		n = n.Children[0]
	}
	if n != nil && n != callee && n.Kind == ir.NodeKindCall {
		return n
	}
	return nil
}

func receiverBase(callee *ir.IRNode) *ir.IRNode {
	n := callee
	for n != nil && n.Kind == ir.NodeKindAttribute && len(n.Children) > 0 {
		n = n.Children[0]
	}
	if n == callee {
		return nil
	}
	return n
}

// memberOf returns the validated-DTO member an argument expression is exactly
// (form.getUsername(), form.name), or the handler parameter itself (an enum
// type is clean); nil otherwise. The solver decides from the parameter's type.
func (e *extractor) memberOf(a *ir.IRNode) *xfile.MemberRead {
	if e.lang != core.LangJava || e.cur == nil || !e.cur.handler {
		return nil
	}
	if a.Kind == ir.NodeKindIdentifier {
		if pi, ok := e.cur.params[a.Text]; ok && !rebound(e.cur.node, a.Text) {
			return &xfile.MemberRead{Param: pi}
		}
		return nil
	}
	recv, key := memberReadOf(a)
	if recv == "" {
		return nil
	}
	if pi, ok := e.cur.params[recv]; ok && e.cur.dto[pi] {
		return &xfile.MemberRead{Param: pi, Name: key}
	}
	return nil
}

func (e *extractor) matchSanitizer(callee string) *Sanitizer {
	for i := range e.cat {
		s := &e.cat[i]
		if s.Callee != nil && s.Callee.MatchString(callee) {
			return s
		}
	}
	return nil
}

func (e *extractor) constantHelper(call *ir.IRNode, callee string) bool {
	if e.symbols == nil || strings.ContainsAny(callee, ".:") || callee == "" {
		return false
	}
	if e.defCount[callee] != 1 || !e.summaries[callee].returnsConstant {
		return false
	}
	scope := e.symbols.ScopeAt(call.Location)
	sym, found := e.symbols.Resolve(callee, scope.ID)
	return found && sym.Kind == symboltable.SymbolFunction
}

func (e *extractor) callDep(call *ir.IRNode) xfile.Dep {
	callee, isNew, calleeNode := e.calleeOf(call)
	pos, kw, spread := callArgs(call, isNew)

	if !isNew {
		if s := e.matchSanitizer(callee); s != nil {
			var inner xfile.Dep
			any := false
			for _, a := range append(append([]*ir.IRNode(nil), pos...), kw...) {
				target := a
				if a.Kind == ir.NodeKindKeywordArg && len(a.Children) > 0 {
					target = a.Children[len(a.Children)-1]
				}
				d := e.dep(target, true)
				if !any {
					inner, any = d, true
				} else {
					inner = unionDep(inner, d)
				}
			}
			if !any || inner.Const {
				return xfile.Dep{Const: any}
			}
			kinds := uint16(s.Kinds)
			san := &xfile.SanDep{Kinds: kinds, Source: inner.Source, Weak: inner.Weak, Params: inner.Params, Calls: inner.Calls}
			if inner.San != nil {
				san.Kinds &= inner.San.Kinds
				san.Source = san.Source || inner.San.Source
				san.Weak = san.Weak || inner.San.Weak
				san.Params = unionInts(san.Params, inner.San.Params)
				san.Calls = unionInts(san.Calls, inner.San.Calls)
			}
			return xfile.Dep{San: san}
		}
	}

	idx := len(e.facts.Calls)
	e.callIdx[call] = idx
	recv, name := splitCallee(callee)
	cs := xfile.CallSite{
		Key:      xfile.NodeKey(call.Location),
		Func:     -1,
		Callee:   callee,
		Recv:     recv,
		RecvCall: -1,
		Name:     name,
		New:      isNew,
		Spread:   spread,
		Line:     call.Location.StartLine,
	}
	if e.cur != nil {
		cs.Func = e.cur.idx
	}
	e.facts.Calls = append(e.facts.Calls, cs)

	var recvDep xfile.Dep
	hasRecv := false
	if !isNew && calleeNode != nil {
		if rc := receiverCall(calleeNode); rc != nil {
			before := len(e.facts.Calls)
			recvDep = e.dep(rc, true)
			hasRecv = true
			if len(e.facts.Calls) > before {
				cs.RecvCall = before
			}
		} else if base := receiverBase(calleeNode); base != nil && recv != "" {
			recvDep = e.dep(base, false)
			hasRecv = true
		}
	}
	for _, a := range pos {
		d := e.dep(a, true)
		d.Member = e.memberOf(a)
		cs.Args = append(cs.Args, d)
	}
	for _, a := range kw {
		nm := str(a, "kwarg_name")
		cs.KwNames = append(cs.KwNames, strings.Trim(nm, `"'`))
		v := a
		if len(a.Children) > 0 {
			v = a.Children[len(a.Children)-1]
		}
		cs.KwArgs = append(cs.KwArgs, e.dep(v, true))
	}
	e.facts.Calls[idx] = cs

	out := xfile.Dep{Calls: []int{idx}}
	if hasRecv {
		out = unionDep(out, xfile.Dep{Params: recvDep.Params, Calls: recvDep.Calls, Source: recvDep.Source, Weak: recvDep.Weak, San: recvDep.San})
	}
	if matchesAny(e.sources, blankParens(callee)+"()") {
		out.Source = true
	}
	if !isNew {
		if e.constantHelper(call, callee) {
			return xfile.Dep{Const: true}
		}
		if constTableLookup(leafText(call), e.constTables) {
			return xfile.Dep{Const: true}
		}
	}
	return out
}

// ------------------------------------------------------ whole-file scans

var dynamicText = regexp.MustCompile(`globals\(\)\[|module\.exports\[|(^|[^\w.$])exports\[`)

func (e *extractor) detectDynamic() {
	nonLiteral := func(call *ir.IRNode, i int) bool {
		pos, _, _ := callArgs(call, false)
		return i < len(pos) && pos[i].Kind != ir.NodeKindLiteral
	}
	dyn := false
	ir.Walk(e.file.Root, func(n *ir.IRNode) bool {
		if dyn {
			return false
		}
		if n.Kind != ir.NodeKindCall {
			return true
		}
		switch str(n, "callee_src") {
		case "getattr", "setattr":
			dyn = nonLiteral(n, 1)
		case "importlib.import_module", "__import__", "import_module":
			dyn = true
		case "require", "import":
			dyn = nonLiteral(n, 0)
		}
		return true
	})
	if !dyn {
		dyn = dynamicText.MatchString(leafText(e.file.Root))
	}
	e.facts.Dynamic = dyn
}

// collectValueRefs records every name used as a value (argument, assigned or
// returned value, container element) rather than called.
func (e *extractor) collectValueRefs() {
	var addRef func(n *ir.IRNode)
	addRef = func(n *ir.IRNode) {
		if n == nil {
			return
		}
		switch n.Kind {
		case ir.NodeKindIdentifier:
			if n.Text != "" {
				e.facts.ValueRefs = append(e.facts.ValueRefs, n.Text)
			}
		case ir.NodeKindAttribute:
			if k := len(n.Children); k > 0 && n.Children[k-1].Kind == ir.NodeKindIdentifier {
				e.facts.ValueRefs = append(e.facts.ValueRefs, n.Children[k-1].Text)
			}
		case ir.NodeKindKeywordArg:
			if k := len(n.Children); k > 0 {
				addRef(n.Children[k-1])
			}
		case ir.NodeKindUnknown:
			if len(n.Children) > 0 {
				switch n.Children[0].Text {
				case "[", "{", "(":
					for _, c := range n.Children {
						addRef(c)
					}
				}
			}
		}
	}
	exportish := func(lhs string) bool {
		lhs = strings.TrimSpace(lhs)
		return lhs == "module.exports" || lhs == "exports" || strings.HasPrefix(lhs, "module.exports.") || strings.HasPrefix(lhs, "exports.")
	}
	ir.Walk(e.file.Root, func(n *ir.IRNode) bool {
		switch n.Kind {
		case ir.NodeKindCall:
			isNew := len(n.Children) > 0 && n.Children[0].Text == "new" && str(n, "callee_src") == ""
			pos, kw, _ := callArgs(n, isNew)
			for _, a := range pos {
				addRef(a)
			}
			for _, a := range kw {
				addRef(a)
			}
		case ir.NodeKindAssignment:
			if len(n.Children) >= 2 && !exportish(str(n, "lhs")) {
				if _, ok := n.Attrs["rhs"]; ok {
					addRef(n.Children[len(n.Children)-1])
				}
			}
		case ir.NodeKindReturn:
			for _, c := range n.Children {
				if !isToken(c) {
					addRef(c)
					break
				}
			}
		}
		return true
	})
}
