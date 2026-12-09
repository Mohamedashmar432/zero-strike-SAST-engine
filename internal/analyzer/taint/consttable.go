package taint

import (
	"regexp"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
)

// constInfo bundles what the constant-value rules (step 2.5 of
// assignmentVerdict) need: which same-name function definitions exist and
// which module-level tables are provably immutable constants. A nil
// *constInfo disables the rules (legacy precision).
type constInfo struct {
	defCount map[string]int
	tables   map[string]bool

	// WP7b validation facts (see validation.go); set once before the walk.
	clean map[string]map[string]bool
	esc   *quoteEscapes
	extra []Sanitizer
}

func (c *constInfo) setValidation(clean map[string]map[string]bool, esc *quoteEscapes, extra []Sanitizer) {
	if c != nil {
		c.clean, c.esc, c.extra = clean, esc, extra
	}
}

func (c *constInfo) cleanMembers() map[string]map[string]bool {
	if c == nil {
		return nil
	}
	return c.clean
}

// entries returns the catalogue for the language plus the file's own schema
// sanitizers.
func (c *constInfo) entries(base []Sanitizer) []Sanitizer {
	if c == nil || len(c.extra) == 0 {
		return base
	}
	return append(append([]Sanitizer(nil), base...), c.extra...)
}

func (c *constInfo) quoteEscaped(n *ir.IRNode, tainted, weak map[string]bool) *Residual {
	if c == nil || c.esc == nil {
		return nil
	}
	return quoteEscapedConcat(n, c.esc, tainted, weak)
}

// constLiteral matches a single scalar literal: a quoted string without
// interpolation, a number, or a boolean/null keyword. Interpolated strings
// (f"", template literals) do not match.
var constLiteral = regexp.MustCompile(`^(?:"(?:[^"\\n]|\.)*"|'(?:[^'\\n]|\.)*'|-?\d[\w.]*|True|False|None|true|false|null|nil|undefined)$`)

func isConstLiteral(s string) bool { return constLiteral.MatchString(strings.TrimSpace(s)) }

var (
	subscriptLookup = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*\[[^\[\]]+\]\s*$`)
	getLookup       = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*\.\s*(?:get|getOrDefault)\(\s*([^,()]+?)\s*(?:,\s*([^,()]+?)\s*)?\)\s*$`)
)

// constTableLookup reports whether rhs is a lookup into a constant table:
// NAME[key], NAME.get(key) or NAME.get(key, <literal>). The key may be
// attacker-controlled (it selects among constants and never flows into the
// result); a non-literal default does flow into the result, so it does not
// qualify.
func constTableLookup(rhs string, tables map[string]bool) bool {
	if len(tables) == 0 {
		return false
	}
	if m := subscriptLookup.FindStringSubmatch(rhs); m != nil {
		return tables[m[1]]
	}
	if m := getLookup.FindStringSubmatch(rhs); m != nil && tables[m[1]] {
		return m[3] == "" || isConstLiteral(m[3])
	}
	return false
}

// singleDef reports whether name is defined exactly once as a function in
// this file (same-name redefinitions make the call target ambiguous).
func (ci *constInfo) singleDef(name string) bool { return ci != nil && ci.defCount[name] == 1 }

var (
	strLiteral   = regexp.MustCompile(`"(?:[^"\\n]|\.)*"|'(?:[^'\\n]|\.)*'`)
	numLiteral   = regexp.MustCompile(`\b\d[\w.]*`)
	identWord    = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	ctorPrefixes = []string{"frozenset(", "set(", "Set.of(", "List.of(", "Map.of(", "new Set(["}
	constWords   = map[string]bool{"True": true, "False": true, "None": true, "true": true, "false": true, "null": true}
	mutators     = map[string]bool{
		"update": true, "push": true, "add": true, "put": true, "set": true, "append": true, "extend": true,
		"pop": true, "remove": true, "clear": true, "setdefault": true, "insert": true, "delete": true,
		"discard": true, "splice": true, "shift": true, "unshift": true, "sort": true, "reverse": true,
		"putAll": true, "putIfAbsent": true, "assign": true, "popitem": true, "fill": true,
	}
)

// constTableRHS reports whether rhs is a literal collection of constants.
func constTableRHS(rhs string, lang core.Language) bool {
	s := strings.TrimSpace(rhs)
	ok := false
	for _, p := range ctorPrefixes {
		if strings.HasPrefix(s, p) {
			ok = true
		}
	}
	if !ok && s != "" && (s[0] == '{' || s[0] == '[' || s[0] == '(') {
		ok = true
	}
	if !ok || strings.ContainsAny(s, "`") || strings.Contains(s, "...") || strings.Contains(s, "**") {
		return false
	}
	t := strLiteral.ReplaceAllString(s, `""`)
	t = numLiteral.ReplaceAllString(t, "0")
	for _, p := range ctorPrefixes {
		t = strings.ReplaceAll(t, p, "(")
	}
	jsKeys := lang == core.LangJavaScript || lang == core.LangTypeScript
	for _, loc := range identWord.FindAllStringIndex(t, -1) {
		w := t[loc[0]:loc[1]]
		if constWords[w] {
			continue
		}
		// An unquoted object key ({a: 'ls'}) is a name, not a value.
		if jsKeys && strings.HasPrefix(strings.TrimLeft(t[loc[1]:], " \t\r\n"), ":") {
			continue
		}
		return false
	}
	// Any remaining call, e.g. ")(" or "](", is not a plain literal.
	return !strings.Contains(t, ")(") && !strings.Contains(t, "](")
}

// moduleConstTables returns the names of module-level variables that are
// constant tables: assigned exactly once in the whole file, at module level
// (no function or class ancestor), to a literal collection of constants,
// never written through a subscript, attribute or mutating call, never passed
// to a call, and never shadowed by a parameter. Any doubt leaves the name out.
func moduleConstTables(file *ir.IRFile) map[string]bool {
	out := make(map[string]bool)
	if file == nil || file.Root == nil {
		return out
	}
	assigns := make(map[string]int)
	cand := make(map[string]bool)
	disq := make(map[string]bool)
	var walk func(n *ir.IRNode, nested bool)
	walk = func(n *ir.IRNode, nested bool) {
		switch n.Kind {
		case ir.NodeKindAssignment:
			lhs, _ := n.Attrs["lhs"].(string)
			rhs, _ := n.Attrs["rhs"].(string)
			if lhs != "" {
				if i := strings.IndexAny(lhs, "[."); i > 0 {
					disq[strings.TrimSpace(lhs[:i])] = true // written through subscript/attribute
				}
				for _, name := range lhsNames(lhs) {
					assigns[name]++
					if !nested && constTableRHS(rhs, file.Language) {
						cand[name] = true
					}
				}
			}
		case ir.NodeKindCall:
			// NAME.update(...), NAME.push(...): a mutating call; and NAME
			// passed directly as an argument (the callee could mutate it).
			callee, _ := n.Attrs["callee_src"].(string)
			if i := strings.LastIndex(callee, "."); i > 0 && mutators[callee[i+1:]] {
				disq[strings.TrimSpace(callee[:i])] = true
			}
			for _, a := range n.Children[min(1, len(n.Children)):] {
				if a.Kind == ir.NodeKindIdentifier {
					disq[a.Text] = true
				}
				for _, d := range a.Children {
					if d.Kind == ir.NodeKindIdentifier {
						disq[d.Text] = true
					}
					if d.Kind == ir.NodeKindKeywordArg {
						if v, _ := d.Attrs["rhs"].(string); v != "" {
							disq[strings.TrimSpace(v)] = true
						}
					}
				}
			}
		case ir.NodeKindFunction:
			if list, ok := n.Attrs["parameters"].([]string); ok {
				for _, p := range list {
					disq[p] = true
				}
			}
			nested = true
		case ir.NodeKindClass:
			nested = true
		}
		for _, c := range n.Children {
			walk(c, nested)
		}
	}
	walk(file.Root, false)
	for name := range cand {
		if assigns[name] == 1 && !disq[name] {
			out[name] = true
		}
	}
	return out
}

// moduleConstScalars returns module-level names assigned exactly once in the
// whole file, outside any function or class, to a scalar literal. A function
// returning one of these returns a constant.
func moduleConstScalars(file *ir.IRFile) map[string]bool {
	out := make(map[string]bool)
	if file == nil || file.Root == nil {
		return out
	}
	assigns := make(map[string]int)
	cand := make(map[string]bool)
	params := make(map[string]bool)
	var walk func(n *ir.IRNode, nested bool)
	walk = func(n *ir.IRNode, nested bool) {
		switch n.Kind {
		case ir.NodeKindAssignment:
			lhs, _ := n.Attrs["lhs"].(string)
			rhs, _ := n.Attrs["rhs"].(string)
			for _, name := range lhsNames(lhs) {
				assigns[name]++
				if !nested && isConstLiteral(rhs) {
					cand[name] = true
				}
			}
		case ir.NodeKindFunction:
			if list, ok := n.Attrs["parameters"].([]string); ok {
				for _, p := range list {
					params[p] = true
				}
			}
			nested = true
		case ir.NodeKindClass:
			nested = true
		}
		for _, c := range n.Children {
			walk(c, nested)
		}
	}
	walk(file.Root, false)
	for name := range cand {
		if assigns[name] == 1 && !params[name] {
			out[name] = true
		}
	}
	return out
}

// constantValue implements step 2.5 of assignmentVerdict: the RHS is a
// plain-identifier call resolving to a same-file function that returns only
// constants and is defined once, or a lookup into a constant table.
func constantValue(n *ir.IRNode, rhs string, summaries map[string]functionSummary, ci *constInfo, symbols symboltable.SymbolTable) bool {
	if constTableLookup(rhs, ci.tables) {
		return true
	}
	if symbols == nil || len(n.Children) == 0 {
		return false
	}
	call := n.Children[len(n.Children)-1]
	if call.Kind != ir.NodeKindCall {
		return false
	}
	name := simpleCalleeName(call)
	if name == "" || !ci.singleDef(name) || !summaries[name].returnsConstant {
		return false
	}
	scope := symbols.ScopeAt(n.Location)
	sym, found := symbols.Resolve(name, scope.ID)
	return found && sym.Kind == symboltable.SymbolFunction
}
