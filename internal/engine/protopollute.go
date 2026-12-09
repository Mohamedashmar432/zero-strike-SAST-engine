package engine

import (
	"regexp"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
)

// Prototype pollution through a hand-rolled recursive merge (WP12).
//
// recursiveMergeUnguarded recognises the copy statement of a function that
// merges one object into another by walking the source's keys:
//
//	function merge(target, source) {
//	  for (const key of Object.keys(source)) {
//	    if (isObject(source[key])) merge(target[key], source[key]);
//	    else target[key] = source[key];   // <- this node
//	  }
//	}
//
// It is structural only. The rule pairs it with tainted_rhs +
// require_real_source, so it fires only when the source object carries strong
// taint (a request body reaching the parameter through the cross-file
// fixpoint, or read directly). A literal __proto__ / "constructor" /
// "prototype" key name anywhere in the file, or a merge that never
// calls itself, keeps the finding silent.

var (
	pollAssignRe = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*=([^=].*)$`)
	// pollGuardRe: the key is compared with, or listed against, a dangerous
	// name. Bare `Object.prototype.hasOwnProperty` does not count: it filters
	// inherited keys, not an own "__proto__" key produced by JSON.parse.
	pollGuardRe  = regexp.MustCompile(`__proto__|["'` + "`" + `](?:constructor|prototype)["'` + "`" + `]`)
	pollBlockCom = regexp.MustCompile(`(?s)/\*.*?\*/`)
	pollLineCom  = regexp.MustCompile(`(?m)(^|[^:"'` + "`" + `])//[^\n]*`)
)

func (fc *fileCtx) recursiveMergeUnguarded(n *ir.IRNode) bool {
	if !isJSLike(fc.lang) || n.Kind != ir.NodeKindAssignment || len(fc.src) == 0 {
		return false
	}
	as, ae, ok := fc.span(n)
	if !ok {
		return false
	}
	m := pollAssignRe.FindStringSubmatch(strings.TrimRight(string(fc.src[as:ae]), "; \t\r\n"))
	if m == nil {
		return false
	}
	target, key, rhs := m[1], m[2], strings.TrimSpace(m[3])
	srcName := ""
	for _, r := range pollRHSRe(key).FindAllStringSubmatch(rhs, -1) {
		if r[1] != target {
			srcName = r[1]
			break
		}
	}
	if srcName == "" {
		return false
	}
	// The merge function: the nearest enclosing function that calls itself by
	// name. Callbacks (forEach) sit between the statement and that function.
	var fn *ir.IRNode
	name := ""
	for p := enclosingFunction(n); p != nil; p = enclosingFunction(p) {
		nm := functionName(p)
		if nm == "" {
			if p.Parent != nil && p.Parent.Kind == ir.NodeKindAssignment {
				nm, _ = p.Parent.Attrs["lhs"].(string)
			}
		}
		if nm != "" && fc.callsItself(p, nm) {
			fn, name = p, nm
			break
		}
	}
	if fn == nil || name == "" {
		return false
	}
	fs, fe, ok := fc.span(fn)
	if !ok || as < fs || ae > fe {
		return false
	}
	// A key blocklist usually lives beside the function (a module-level
	// array or Set), so the guard check covers the whole file.
	if pollGuardRe.MatchString(stripJSComments(string(fc.src))) {
		return false
	}
	// The statement must sit inside a loop over the source's keys, bound to
	// the same key variable, that starts before it in the merge function.
	body := stripJSComments(string(fc.src[fs:as]))
	return keyLoopRe(key, srcName).MatchString(body)
}

func pollRHSRe(key string) *regexp.Regexp {
	return regexp.MustCompile(`([A-Za-z_$][\w$.]*)\s*\[\s*` + regexp.QuoteMeta(key) + `\s*\]`)
}

func keyLoopRe(key, src string) *regexp.Regexp {
	k, s := regexp.QuoteMeta(key), regexp.QuoteMeta(src)
	return regexp.MustCompile(
		`for\s*\(\s*(?:const|let|var)?\s*` + k + `\s+(?:in|of)\s+(?:Object\.keys\(\s*` + s + `\s*\)|` + s + `)\s*\)` +
			`|Object\.keys\(\s*` + s + `\s*\)\s*\.forEach\(\s*(?:function\s*)?\(?\s*` + k + `\b`)
}

func (fc *fileCtx) callsItself(f *ir.IRNode, name string) bool {
	for _, d := range ir.Descendants(f) {
		if d.Kind != ir.NodeKindCall {
			continue
		}
		c := fc.callee(d)
		if c == name || strings.HasSuffix(c, "."+name) {
			return true
		}
	}
	return false
}

func stripJSComments(s string) string {
	s = pollBlockCom.ReplaceAllString(s, "")
	return pollLineCom.ReplaceAllString(s, "$1")
}
