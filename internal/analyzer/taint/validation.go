package taint

import (
	"regexp"
	"sort"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// Bean-validation and schema-validation guards (Phase 3, WP7b).
//
// Every claim here is "this value cannot carry attacker-chosen content", and a
// wrong claim silently drops a true positive, so each recogniser is narrow and
// anything it cannot prove behaves as before:
//
//   - a Java handler parameter (or a field of a @Valid DTO parameter) whose
//     bean-validation constraint restricts content: a @Pattern whose regexp is a
//     full-match over a safe character class, a numeric constraint, or an enum
//     type. @Size, @NotNull, @NotBlank, @Email and @Length never qualify: they
//     bound length or presence, not content (decision D6).
//   - Java SQL quote escaping, `x.replace("'", "''")`, but only where the value
//     sits between single quotes in the string it is concatenated into.
//   - JS/TS zod and joi schemas built only from numbers, enums and a safe
//     anchored regex.

// ------------------------------------------------------------ safe regexps

// safeClassBodyV accepts the body of a character class built only from a-z,
// A-Z, 0-9, \w, \d, _ and (as the last character) -. The same rule as the
// engine's safeClassBody (engine imports this package, so it cannot be shared).
func safeClassBodyV(body string) bool {
	body = strings.TrimSuffix(body, "-")
	if body == "" {
		return false
	}
	for body != "" {
		switch {
		case strings.HasPrefix(body, "a-z"), strings.HasPrefix(body, "A-Z"), strings.HasPrefix(body, "0-9"):
			body = body[3:]
		case strings.HasPrefix(body, `\w`), strings.HasPrefix(body, `\d`):
			body = body[2:]
		case body[0] == '_':
			body = body[1:]
		default:
			return false
		}
	}
	return true
}

var quantifierBraces = regexp.MustCompile(`^\{\d+(?:,\d*)?\}`)

// safeFullMatchRegexp reports whether r, matched against the whole value,
// admits only letters, digits and underscore (and dash inside a class): a
// sequence of safe atoms (a safe class, \w, \d, a letter or digit), each with
// an optional quantifier. `.`, `\S`, `[^...]`, groups and alternation are all
// refused. Leading ^ and trailing $ are ignored (the match is anchored by the
// caller).
func safeFullMatchRegexp(r string) bool {
	r = strings.TrimPrefix(r, "^")
	r = strings.TrimSuffix(r, "$")
	if r == "" {
		return false
	}
	atoms := 0
	for i := 0; i < len(r); {
		switch c := r[i]; {
		case c == '[':
			j := strings.IndexByte(r[i:], ']')
			if j < 0 || !safeClassBodyV(r[i+1:i+j]) {
				return false
			}
			i += j + 1
		case strings.HasPrefix(r[i:], `\w`), strings.HasPrefix(r[i:], `\d`):
			i += 2
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			i++
		default:
			return false
		}
		atoms++
		if i < len(r) {
			switch r[i] {
			case '*', '+', '?':
				i++
			case '{':
				m := quantifierBraces.FindString(r[i:])
				if m == "" {
					return false
				}
				i += len(m)
			}
		}
	}
	return atoms > 0
}

// ---------------------------------------------------------- annotations

// numericConstraints are the bean-validation annotations that bound a number.
var numericConstraints = map[string]bool{
	"Min": true, "Max": true, "Digits": true, "Positive": true, "PositiveOrZero": true,
	"Negative": true, "NegativeOrZero": true,
}

var patternRegexpArg = regexp.MustCompile(`(?:^|[,\s])regexp\s*=\s*"`)

// patternRegexp extracts the regexp of a @Pattern argument list
// (`regexp = "[a-z]*", message = "..."`; string escapes already undone once).
// It refuses anything it cannot read unambiguously.
func patternRegexp(args string) (string, bool) {
	loc := patternRegexpArg.FindStringIndex(args)
	if loc == nil {
		return "", false
	}
	rest := args[loc[1]:]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return "", false
	}
	if tail := strings.TrimSpace(rest[end+1:]); tail != "" && tail[0] != ',' {
		return "", false
	}
	return rest[:end], true
}

// annotationClears reports whether one annotation (simple name and raw
// argument text, "" when it has none) restricts the content of a value.
func annotationClears(name, args string) bool {
	switch {
	case name == "Pattern":
		r, ok := patternRegexp(args)
		return ok && safeFullMatchRegexp(r)
	case numericConstraints[name]:
		return true
	}
	return false
}

// splitAnnotation splits "Pattern(regexp = ...)" into name and argument text.
func splitAnnotation(entry string) (name, args string) {
	i := strings.IndexByte(entry, '(')
	if i < 0 {
		return strings.TrimSpace(entry), ""
	}
	return strings.TrimSpace(entry[:i]), strings.TrimSuffix(entry[i+1:], ")")
}

// paramAnnotations returns the annotations of parameter i of fn as
// (name, argument text) pairs, from param_attrs and param_attr_args.
func paramAnnotations(fn *ir.IRNode, i int) [][2]string {
	attrs := strs(fn, "param_attrs")
	if i >= len(attrs) {
		return nil
	}
	withArgs := map[string]string{}
	if pa := strs(fn, "param_attr_args"); i < len(pa) && pa[i] != "" {
		for _, e := range strings.Split(pa[i], ";;") {
			n, a := splitAnnotation(e)
			withArgs[n] = a
		}
	}
	var out [][2]string
	for _, n := range strings.Split(attrs[i], ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, [2]string{n, withArgs[n]})
		}
	}
	return out
}

// isHandlerMethod reports whether fn is a request handler the framework
// validates parameters for: a Spring *Mapping method or a JAX-RS resource
// method. Constraint annotations elsewhere are not enforced when the method is
// called directly, so they prove nothing.
func isHandlerMethod(fn *ir.IRNode) bool {
	for _, a := range strs(fn, "attributes") {
		switch a {
		case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "Path":
			return true
		}
		if strings.HasSuffix(a, "Mapping") {
			return true
		}
	}
	return false
}

// paramType returns the simple type name of parameter i of fn.
func paramType(fn *ir.IRNode, i int) string {
	types := strs(fn, "param_types")
	if i >= len(types) {
		return ""
	}
	return xfile.SimpleTypeName(types[i])
}

// paramConstrained reports whether a handler parameter carries a content
// constraint of its own (a safe @Pattern or a numeric constraint).
func paramConstrained(fn *ir.IRNode, i int) bool {
	if !isHandlerMethod(fn) {
		return false
	}
	for _, a := range paramAnnotations(fn, i) {
		if annotationClears(a[0], a[1]) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------ class facts

// isEnumClass reports whether class node c is an enum declaration.
func isEnumClass(c *ir.IRNode) bool {
	for _, ch := range c.Children {
		if ch.Kind == ir.NodeKindUnknown && len(ch.Children) == 0 && ch.Text == "enum" {
			return true
		}
	}
	return false
}

// classCleanFields returns the fields of class node c whose annotations
// restrict content, sorted by declaration order.
func classCleanFields(c *ir.IRNode) []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range strs(c, "field_attrs") {
		i := strings.IndexByte(e, '|')
		if i <= 0 {
			continue
		}
		field := e[:i]
		name, args := splitAnnotation(e[i+1:])
		if !seen[field] && annotationClears(name, args) {
			seen[field] = true
			out = append(out, field)
		}
	}
	return out
}

// classFieldTypes maps each instance field of class node c to its declared
// simple type name, read from the declaration's own syntax.
func classFieldTypes(c *ir.IRNode) map[string]string {
	out := map[string]string{}
	var visit func(n *ir.IRNode, depth int)
	visit = func(n *ir.IRNode, depth int) {
		for i, ch := range n.Children {
			switch {
			case ch.Kind == ir.NodeKindFunction || ch.Kind == ir.NodeKindClass:
				continue
			case ch.Kind == ir.NodeKindAssignment && i > 0:
				if lhs, _ := ch.Attrs["lhs"].(string); lhs != "" && n.Children[i-1].Kind == ir.NodeKindIdentifier {
					out[lhs] = n.Children[i-1].Text
				}
			default:
				if depth < 3 {
					visit(ch, depth+1)
				}
			}
		}
	}
	visit(c, 0)
	return out
}

// ClassFacts fills the bean-validation facts of a Java class node into the
// cross-file class record.
func classFacts(n *ir.IRNode, c *xfile.Class) {
	c.Enum = isEnumClass(n)
	c.CleanFields = classCleanFields(n)
	c.Getters = append([]string(nil), strs(n, "field_getters")...)
}

// typeInfoFor answers what is known about the Java type name: from the
// cross-file view when there is one (project-wide, ambiguity-aware), else from
// the classes of this file alone.
type typeResolver struct {
	view  xfile.TypeView
	local map[string]xfile.TypeInfo
}

func newTypeResolver(file *ir.IRFile, view xfile.FileView) *typeResolver {
	r := &typeResolver{}
	if tv, ok := view.(xfile.TypeView); ok && tv != nil {
		r.view = tv
		return r
	}
	by := map[string][]*ir.IRNode{}
	ir.Walk(file.Root, func(n *ir.IRNode) bool {
		if n.Kind == ir.NodeKindClass {
			if name, _ := n.Attrs["class_name"].(string); name != "" {
				by[name] = append(by[name], n)
			}
		}
		return true
	})
	enum := func(t string) bool {
		cs := by[xfile.SimpleTypeName(t)]
		return len(cs) == 1 && isEnumClass(cs[0])
	}
	r.local = map[string]xfile.TypeInfo{}
	for name, cs := range by {
		if len(cs) != 1 {
			continue
		}
		c := cs[0]
		ti := xfile.TypeInfo{Enum: isEnumClass(c)}
		clean := map[string]bool{}
		for _, f := range classCleanFields(c) {
			clean[f] = true
		}
		for f, t := range classFieldTypes(c) {
			if enum(t) {
				clean[f] = true
			}
		}
		for f := range clean {
			ti.Clean = append(ti.Clean, f)
		}
		for _, g := range strs(c, "field_getters") {
			if i := strings.IndexByte(g, '|'); i > 0 && clean[g[i+1:]] {
				ti.Clean = append(ti.Clean, "()"+g[:i])
			}
		}
		if ti.Enum || len(ti.Clean) > 0 {
			r.local[name] = ti
		}
	}
	return r
}

func (r *typeResolver) info(name string) (xfile.TypeInfo, bool) {
	if r == nil || name == "" {
		return xfile.TypeInfo{}, false
	}
	if r.view != nil {
		return r.view.TypeInfo(name)
	}
	t, ok := r.local[name]
	return t, ok
}

// -------------------------------------------------- validated DTO parameters

var bindingResultTypes = map[string]bool{"BindingResult": true, "Errors": true}
var errorCheckMethods = map[string]bool{"hasErrors": true, "hasFieldErrors": true, "hasGlobalErrors": true}

// calleeLast returns the last name of a call's callee ("errors.hasErrors" ->
// "hasErrors"), "" for anything else.
func calleeLast(call *ir.IRNode) string {
	if call.Kind != ir.NodeKindCall || len(call.Children) == 0 {
		return ""
	}
	c := call.Children[0]
	switch c.Kind {
	case ir.NodeKindIdentifier:
		return c.Text
	case ir.NodeKindAttribute:
		for i := len(c.Children) - 1; i >= 0; i-- {
			if c.Children[i].Kind == ir.NodeKindIdentifier {
				return c.Children[i].Text
			}
		}
	}
	return ""
}

// bindingErrorsChecked reports whether fn, which receives a BindingResult,
// asks it whether binding failed. A handler that collects the errors and never
// looks lets a rejected value through, so nothing is proven about its DTOs.
func bindingErrorsChecked(fn *ir.IRNode) bool {
	types := strs(fn, "param_types")
	has := false
	for _, t := range types {
		if bindingResultTypes[xfile.SimpleTypeName(t)] {
			has = true
		}
	}
	if !has {
		return true
	}
	found := false
	ir.Walk(fn, func(n *ir.IRNode) bool {
		if n.Kind == ir.NodeKindCall && errorCheckMethods[calleeLast(n)] {
			found = true
		}
		return !found
	})
	return found
}

// rebound reports whether name is assigned or rebound anywhere in fn's body.
func rebound(fn *ir.IRNode, name string) bool {
	hit := false
	ir.Walk(fn, func(n *ir.IRNode) bool {
		switch n.Kind {
		case ir.NodeKindAssignment:
			if lhs, _ := n.Attrs["lhs"].(string); strings.TrimSpace(lhs) == name {
				hit = true
			}
		case ir.NodeKindIdentifier:
			if n.Text == name && isBindingIdent(n) {
				hit = true
			}
		}
		return !hit
	})
	return hit
}

// mutated reports whether fn changes a member of the object name refers to
// after binding (name.setX(...) or name.x = ...): the validated value is then
// no longer what the handler reads.
func mutated(fn *ir.IRNode, name string) bool {
	hit := false
	ir.Walk(fn, func(n *ir.IRNode) bool {
		switch n.Kind {
		case ir.NodeKindCall:
			if len(n.Children) > 0 && n.Children[0].Kind == ir.NodeKindAttribute {
				a := n.Children[0]
				if len(a.Children) > 0 && a.Children[0].Kind == ir.NodeKindIdentifier && a.Children[0].Text == name &&
					strings.HasPrefix(calleeLast(n), "set") {
					hit = true
				}
			}
		case ir.NodeKindAssignment:
			if lhs, _ := n.Attrs["lhs"].(string); strings.HasPrefix(strings.TrimSpace(lhs), name+".") {
				hit = true
			}
		}
		return !hit
	})
	return hit
}

// validatedDTOParam reports whether parameter i of fn is a DTO whose
// constraints the framework has enforced before the handler body runs:
// @Valid or @Validated on a handler method, any BindingResult checked, the
// name never rebound. The simple type name is returned.
func validatedDTOParam(fn *ir.IRNode, i int) (string, bool) {
	params := strs(fn, "parameters")
	if i >= len(params) || !isHandlerMethod(fn) {
		return "", false
	}
	valid := false
	for _, a := range paramAnnotations(fn, i) {
		if a[0] == "Valid" || a[0] == "Validated" {
			valid = true
		}
	}
	t := paramType(fn, i)
	if !valid || t == "" || t[0] < 'A' || t[0] > 'Z' {
		return "", false
	}
	if !bindingErrorsChecked(fn) || rebound(fn, params[i]) || mutated(fn, params[i]) {
		return "", false
	}
	return t, true
}

// CleanMemberKey is the key under which a getter call is recorded in
// Result.CleanMembers ("()getUsername"); a field read uses the field name.
func CleanMemberKey(getter string) string { return "()" + getter }

// buildCleanMembers computes Result.CleanMembers: parameter name -> members
// whose value the validation proved clean. A name several functions declare
// keeps only what every declaration agrees on.
func buildCleanMembers(file *ir.IRFile, tr *typeResolver) map[string]map[string]bool {
	if file.Language != core.LangJava {
		return nil
	}
	agreed := map[string]map[string]bool{}
	dropped := map[string]bool{}
	ir.Walk(file.Root, func(n *ir.IRNode) bool {
		if n.Kind != ir.NodeKindFunction {
			return true
		}
		for i, p := range strs(n, "parameters") {
			if p == "" || dropped[p] {
				continue
			}
			var set map[string]bool
			if t, ok := validatedDTOParam(n, i); ok {
				if ti, ok := tr.info(t); ok && len(ti.Clean) > 0 {
					set = map[string]bool{}
					for _, m := range ti.Clean {
						set[m] = true
					}
				}
			}
			if set == nil {
				dropped[p] = true
				delete(agreed, p)
				continue
			}
			if prev, ok := agreed[p]; ok {
				for m := range prev {
					if !set[m] {
						delete(prev, m)
					}
				}
			} else {
				agreed[p] = set
			}
		}
		return true
	})
	for p, s := range agreed {
		if len(s) == 0 {
			delete(agreed, p)
		}
	}
	if len(agreed) == 0 {
		return nil
	}
	return agreed
}

// CleanMemberRead reports whether identifier id is the receiver of a member
// read the validation proved clean: `form.getUsername()` or `form.username`
// where cm[form] holds the member.
func CleanMemberRead(id *ir.IRNode, cm map[string]map[string]bool) bool {
	if len(cm) == 0 || id == nil || id.Kind != ir.NodeKindIdentifier {
		return false
	}
	set := cm[id.Text]
	p := id.Parent
	if set == nil || p == nil || p.Kind != ir.NodeKindAttribute || len(p.Children) == 0 || p.Children[0] != id {
		return false
	}
	// The name must be a parameter of the function the read sits in: a local of
	// the same name elsewhere is a different object.
	if fn := nearestFunc(id); fn == nil || !containsString(strs(fn, "parameters"), id.Text) {
		return false
	}
	member := ""
	for _, c := range p.Children[1:] {
		if c.Kind == ir.NodeKindIdentifier {
			if member != "" {
				return false
			}
			member = c.Text
		} else if !(c.Kind == ir.NodeKindUnknown && len(c.Children) == 0 && c.Text == ".") {
			return false
		}
	}
	if member == "" {
		return false
	}
	if call := p.Parent; call != nil && call.Kind == ir.NodeKindCall && len(call.Children) > 0 && call.Children[0] == p {
		ac, _ := call.Attrs["argument_count"].(int)
		return ac == 0 && set[CleanMemberKey(member)]
	}
	return set[member]
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// memberReadOf returns the receiver identifier of an expression that is
// exactly `p.getX()` or `p.x`, with the member key.
func memberReadOf(n *ir.IRNode) (recv, key string) {
	if n == nil {
		return "", ""
	}
	attr, getter := n, false
	if n.Kind == ir.NodeKindCall {
		if len(n.Children) == 0 || n.Children[0].Kind != ir.NodeKindAttribute {
			return "", ""
		}
		if ac, _ := n.Attrs["argument_count"].(int); ac != 0 {
			return "", ""
		}
		attr, getter = n.Children[0], true
	}
	if attr.Kind != ir.NodeKindAttribute || len(attr.Children) == 0 || attr.Children[0].Kind != ir.NodeKindIdentifier {
		return "", ""
	}
	member := ""
	for _, c := range attr.Children[1:] {
		if c.Kind == ir.NodeKindIdentifier {
			if member != "" {
				return "", ""
			}
			member = c.Text
		} else if !(c.Kind == ir.NodeKindUnknown && len(c.Children) == 0 && c.Text == ".") {
			return "", ""
		}
	}
	if member == "" {
		return "", ""
	}
	if getter {
		member = CleanMemberKey(member)
	}
	return attr.Children[0].Text, member
}

// -------------------------------------------------- parameter-level clearing

// clearValidatedParams removes the seed of every Java handler parameter whose
// own constraint restricts its content (a safe @Pattern, a numeric constraint,
// or an enum type). The taint map is keyed by name, so a name is cleared only
// when every declaration of it in the file is such a parameter; a seed any
// other function gave it stands.
func clearValidatedParams(file *ir.IRFile, tr *typeResolver, drop func(name string)) {
	if file.Language != core.LangJava {
		return
	}
	clear := map[string]bool{}
	keep := map[string]bool{}
	ir.Walk(file.Root, func(n *ir.IRNode) bool {
		if n.Kind != ir.NodeKindFunction {
			return true
		}
		for i, p := range strs(n, "parameters") {
			if p == "" {
				continue
			}
			ok := paramConstrained(n, i)
			if !ok && isHandlerMethod(n) {
				if ti, found := tr.info(paramType(n, i)); found && ti.Enum {
					ok = true
				}
			}
			if ok && !rebound(n, p) {
				clear[p] = true
			} else {
				keep[p] = true
			}
		}
		return true
	})
	for p := range clear {
		if !keep[p] {
			drop(p)
		}
	}
}

// ----------------------------------------------------- SQL quote escaping

var quoteEscapeRHS = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*\.\s*(?:replace|replaceAll)\(\s*(?:"'"|'\\'')\s*,\s*(?:"''"|"\\""|'"'|"")\s*\)\s*$`)

// quoteEscapes maps a function to the names whose last assignment, in source
// order, makes a quote-escaped copy of something (`s = s.replace("'", "''")`),
// with that assignment. A name bound by a construct the pass does not track
// (loop variable, catch parameter, pattern binding) is left out. Whether the
// escape provably precedes a given use is decided at the use.
//
// count holds how often each simple name is assigned anywhere in the file. The
// name map is one verdict per name per file, so a query variable is only
// decided clean when no other function writes the same name: a later clean
// write must never hide an earlier tainted one.
type quoteEscapes struct {
	byFn  map[*ir.IRNode]map[string]*ir.IRNode
	count map[string]int
}

func buildQuoteEscapes(file *ir.IRFile) *quoteEscapes {
	if file.Language != core.LangJava {
		return nil
	}
	last := map[*ir.IRNode]map[string]*ir.IRNode{}
	count := map[string]int{}
	ir.Walk(file.Root, func(n *ir.IRNode) bool {
		if n.Kind != ir.NodeKindAssignment {
			return true
		}
		owner, inClass := ownerOf(n)
		lhs, _ := n.Attrs["lhs"].(string)
		lhs = strings.TrimSpace(lhs)
		if _, has := n.Attrs["rhs"]; has && simpleIdent.MatchString(lhs) {
			count[lhs]++
		}
		if owner == nil || inClass || !simpleIdent.MatchString(lhs) {
			return true
		}
		if last[owner] == nil {
			last[owner] = map[string]*ir.IRNode{}
		}
		last[owner][lhs] = n // Walk is source order: the last write wins
		return true
	})
	var out *quoteEscapes
	for fn, byName := range last {
		for name, def := range byName {
			rhs, _ := def.Attrs["rhs"].(string)
			if !quoteEscapeRHS.MatchString(rhs) || bindingPoisoned(fn, name) {
				continue
			}
			if out == nil {
				out = &quoteEscapes{byFn: map[*ir.IRNode]map[string]*ir.IRNode{}, count: count}
			}
			if out.byFn[fn] == nil {
				out.byFn[fn] = map[string]*ir.IRNode{}
			}
			out.byFn[fn][name] = def
		}
	}
	return out
}

// bindingPoisoned reports whether name is bound in fn by something other than
// a plain assignment (a loop variable, catch parameter, lambda parameter,
// pattern binding), which the pass does not track.
func bindingPoisoned(fn *ir.IRNode, name string) bool {
	hit := false
	ir.Walk(fn, func(n *ir.IRNode) bool {
		if n.Kind == ir.NodeKindIdentifier && n.Text == name && isBindingIdent(n) {
			hit = true
		}
		return !hit
	})
	return hit
}

// concatOperands flattens a left-nested `a + b + c` into its operands; any
// other expression is its own single operand.
func concatOperands(n *ir.IRNode) []*ir.IRNode {
	if n.Kind != ir.NodeKindBinaryOp {
		return []*ir.IRNode{n}
	}
	plus, other := false, false
	for _, c := range n.Children {
		if c.Kind == ir.NodeKindUnknown && len(c.Children) == 0 {
			if strings.TrimSpace(c.Text) == "+" {
				plus = true
			} else {
				other = true
			}
		}
	}
	if !plus || other {
		return []*ir.IRNode{n}
	}
	var out []*ir.IRNode
	for _, c := range n.Children {
		if c.Kind == ir.NodeKindUnknown && len(c.Children) == 0 {
			continue
		}
		out = append(out, concatOperands(c)...)
	}
	return out
}

// stringLiteralText returns the content of a double-quoted string literal node.
func stringLiteralText(n *ir.IRNode) (string, bool) {
	if n.Kind != ir.NodeKindLiteral || len(n.Children) == 0 || n.Children[0].Text != `"` {
		return "", false
	}
	return n.Text, true
}

// quotedBetween reports whether operand i of a concatenation sits between
// single quotes: the literal before it ends in an unescaped ' and the literal
// after it starts with one.
func quotedBetween(ops []*ir.IRNode, i int) bool {
	if i == 0 || i+1 >= len(ops) {
		return false
	}
	before, ok1 := stringLiteralText(ops[i-1])
	after, ok2 := stringLiteralText(ops[i+1])
	if !ok1 || !ok2 || !strings.HasSuffix(before, "'") || strings.HasSuffix(before, `\'`) || !strings.HasPrefix(after, "'") {
		return false
	}
	return true
}

// quoteEscapedConcat decides an assignment whose right-hand side builds a SQL
// string from quote-escaped values only: every tainted identifier in it is a
// quote-escaped name (see buildQuoteEscapes), the escaping assignment provably
// runs first, and each use is a direct operand between single quotes. It
// returns the residual (clean for SQL only) or nil when it does not apply.
func quoteEscapedConcat(n *ir.IRNode, esc *quoteEscapes, tainted, weak map[string]bool) *Residual {
	if esc == nil || len(n.Children) == 0 {
		return nil
	}
	owner, inClass := ownerOf(n)
	if lhs, _ := n.Attrs["lhs"].(string); owner == nil || inClass || esc.byFn[owner] == nil || esc.count[strings.TrimSpace(lhs)] != 1 {
		return nil
	}
	rhs := n.Children[len(n.Children)-1]
	ops := concatOperands(rhs)
	opIndex := map[*ir.IRNode]int{}
	for i, o := range ops {
		opIndex[o] = i
	}
	all := true
	seen := false
	for _, d := range append([]*ir.IRNode{rhs}, ir.Descendants(rhs)...) {
		if d.Kind != ir.NodeKindIdentifier || !tainted[d.Text] {
			continue
		}
		def := esc.byFn[owner][d.Text]
		i, direct := opIndex[d]
		if def == nil || !direct || !quotedBetween(ops, i) {
			return nil
		}
		if def.Location.EndLine > n.Location.StartLine ||
			def.Location.EndLine == n.Location.StartLine && def.Location.EndCol > n.Location.StartCol ||
			!dominates(&flowDef{node: def}, n) {
			return nil
		}
		seen = true
		all = all && weak[d.Text]
	}
	if !seen {
		return nil
	}
	return &Residual{Except: Set(KindSQL), Weak: all}
}

// ------------------------------------------------------------ zod and joi

var (
	zodEnumArg = regexp.MustCompile(`^\[\s*(?:"[^"\\]*"|'[^'\\]*')(?:\s*,\s*(?:"[^"\\]*"|'[^'\\]*'))*\s*,?\s*\]$`)
	jsRegexLit = regexp.MustCompile(`^/(.+)/([a-z]*)$`)
)

type schemaCall struct{ name, args string }

// parseSchemaChain splits `root.a(args).b(args)` into its root identifier and
// calls. It refuses anything that is not exactly that shape.
func parseSchemaChain(s string) (root string, calls []schemaCall, ok bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ";")
	s = strings.ReplaceAll(s, "z.coerce.", "z.")
	i := 0
	ident := func() string {
		j := i
		for j < len(s) && (s[j] == '_' || s[j] == '$' || s[j] >= '0' && s[j] <= '9' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z') {
			j++
		}
		w := s[i:j]
		i = j
		return w
	}
	root = ident()
	if root == "" {
		return "", nil, false
	}
	for i < len(s) {
		if s[i] != '.' {
			return "", nil, false
		}
		i++
		name := ident()
		if name == "" || i >= len(s) || s[i] != '(' {
			return "", nil, false
		}
		depth, j := 0, i
		var quote byte
		for ; j < len(s); j++ {
			c := s[j]
			if quote != 0 {
				if c == '\\' {
					j++
				} else if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
			} else if c == '(' {
				depth++
			} else if c == ')' {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		if depth != 0 || j >= len(s) {
			return "", nil, false
		}
		calls = append(calls, schemaCall{name, strings.TrimSpace(s[i+1 : j])})
		i = j + 1
	}
	return root, calls, len(calls) > 0
}

// jsRegexSafe judges a JS regex literal passed to .regex()/.pattern(): it must
// be anchored at both ends, carry no multiline flag, and be a safe
// full-match.
func jsRegexSafe(arg string) bool {
	m := jsRegexLit.FindStringSubmatch(strings.TrimSpace(arg))
	if m == nil || strings.ContainsAny(m[2], "msg") {
		return false
	}
	body := m[1]
	return strings.HasPrefix(body, "^") && strings.HasSuffix(body, "$") && !strings.HasSuffix(body, `\$`) && safeFullMatchRegexp(body)
}

var (
	zodNumberMods = map[string]bool{"int": true, "min": true, "max": true, "gt": true, "gte": true, "lt": true, "lte": true,
		"positive": true, "negative": true, "nonnegative": true, "nonpositive": true, "multipleOf": true, "step": true,
		"finite": true, "safe": true, "optional": true, "nullable": true}
	zodStringMods = map[string]bool{"min": true, "max": true, "length": true, "trim": true, "toLowerCase": true,
		"toUpperCase": true, "optional": true, "nullable": true}
	joiNumberMods = map[string]bool{"integer": true, "min": true, "max": true, "greater": true, "less": true,
		"positive": true, "negative": true, "port": true, "precision": true, "required": true, "optional": true}
	joiStringMods = map[string]bool{"min": true, "max": true, "length": true, "trim": true, "lowercase": true,
		"uppercase": true, "required": true, "optional": true}
)

// safeSchema judges a zod or joi schema expression: true only for a number, an
// enum/literal, or a string restricted by a safe anchored regex (or alphanum).
func safeSchema(expr string) bool {
	root, calls, ok := parseSchemaChain(expr)
	if !ok {
		return false
	}
	head, rest := calls[0], calls[1:]
	switch root {
	case "z":
		switch head.name {
		case "number", "boolean":
			return allIn(rest, zodNumberMods)
		case "enum":
			return zodEnumArg.MatchString(head.args) && allIn(rest, map[string]bool{"optional": true, "nullable": true})
		case "nativeEnum":
			return simpleIdentArg(head.args) && allIn(rest, map[string]bool{"optional": true, "nullable": true})
		case "literal":
			return literalArg(head.args) && allIn(rest, map[string]bool{"optional": true, "nullable": true})
		case "string":
			return stringRestricted(rest, "regex", zodStringMods)
		}
	case "Joi":
		switch head.name {
		case "number":
			return allIn(rest, joiNumberMods)
		case "string":
			return stringRestricted(rest, "pattern", joiStringMods) || stringRestricted(rest, "regex", joiStringMods) || stringAlphanum(rest)
		}
	}
	return false
}

func allIn(calls []schemaCall, allowed map[string]bool) bool {
	for _, c := range calls {
		if !allowed[c.name] {
			return false
		}
	}
	return true
}

var identArgRE = regexp.MustCompile(`^[A-Za-z_$][\w$.]*$`)
var literalArgRE = regexp.MustCompile(`^(?:"[^"\\]*"|'[^'\\]*'|-?\d+(?:\.\d+)?)$`)

func simpleIdentArg(a string) bool { return identArgRE.MatchString(a) }
func literalArg(a string) bool     { return literalArgRE.MatchString(a) }

// stringRestricted: a string schema whose calls include one safe regex call
// and otherwise only narrowing modifiers.
func stringRestricted(rest []schemaCall, regexMethod string, mods map[string]bool) bool {
	found := false
	for _, c := range rest {
		switch {
		case c.name == regexMethod:
			if !jsRegexSafe(strings.SplitN(c.args, ",", 2)[0]) {
				return false
			}
			found = true
		case mods[c.name]:
		default:
			return false
		}
	}
	return found
}

func stringAlphanum(rest []schemaCall) bool {
	found := false
	for _, c := range rest {
		switch {
		case c.name == "alphanum" && c.args == "":
			found = true
		case joiStringMods[c.name]:
		default:
			return false
		}
	}
	return found
}

// schemaRoot returns "z" or "Joi" for a safe schema expression, "" otherwise.
func schemaRoot(expr string) string {
	if !safeSchema(expr) {
		return ""
	}
	root, _, _ := parseSchemaChain(expr)
	return root
}

// schemaEntries returns the per-file catalogue entries for the schemas the
// file declares: `const idSchema = z.number()` makes `idSchema.parse(...)` a
// sanitizer for every sink kind (joi: `validateAsync`, which throws on
// failure; `validate(x).value` is not used because it keeps the raw value
// beside an error). A name counts only when every assignment of it in the
// file is a safe schema of one library. nil for other languages.
func schemaEntries(file *ir.IRFile) []Sanitizer {
	if file.Language != core.LangJavaScript && file.Language != core.LangTypeScript {
		return nil
	}
	root := map[string]string{}
	unsafe := map[string]bool{}
	ir.Walk(file.Root, func(n *ir.IRNode) bool {
		if n.Kind != ir.NodeKindAssignment {
			return true
		}
		lhs, _ := n.Attrs["lhs"].(string)
		lhs = strings.TrimSpace(lhs)
		if !simpleIdent.MatchString(lhs) {
			return true
		}
		rhs, _ := n.Attrs["rhs"].(string)
		r := schemaRoot(rhs)
		if r == "" || (root[lhs] != "" && root[lhs] != r) {
			unsafe[lhs] = true
		}
		root[lhs] = r
		return true
	})
	byLib := map[string][]string{}
	for name, r := range root {
		if r != "" && !unsafe[name] {
			byLib[r] = append(byLib[r], regexp.QuoteMeta(name))
		}
	}
	var out []Sanitizer
	for _, lib := range []struct{ root, method string }{{"z", `parse|parseAsync`}, {"Joi", `validateAsync`}} {
		names := byLib[lib.root]
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		c, sc := call(`(?:` + strings.Join(names, "|") + `)\.(?:` + lib.method + `)`)
		out = append(out, Sanitizer{ID: "js.schema." + lib.root, Lang: file.Language, Callee: c, Kinds: AllKinds, Cast: true, scan: sc})
	}
	return out
}
