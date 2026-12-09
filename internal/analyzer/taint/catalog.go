package taint

import (
	"regexp"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// SinkKind classifies what a sink does with its argument: a sanitizer is only
// meaningful for the kinds it neutralizes (shlex.quote protects a shell
// command, not an HTML page).
type SinkKind uint16

const (
	KindSQL SinkKind = iota
	KindShell
	KindPath
	KindHTML
	KindURL
	KindCode
	KindLDAP
	KindXPath
	KindNoSQL
	KindLog
	KindRedirect
	KindTemplate
	KindDeserialization
	KindHeader

	// KindNone is the "no kind" sentinel (a rule that opts out, or has none).
	KindNone SinkKind = 15
)

// SinkKindSet is a bit set of SinkKinds.
type SinkKindSet uint16

// AllKinds neutralizes every sink kind (a numeric cast).
const AllKinds SinkKindSet = 0xFFFF

var sinkKindNames = map[string]SinkKind{
	"sql": KindSQL, "shell": KindShell, "path": KindPath, "html": KindHTML,
	"url": KindURL, "code": KindCode, "ldap": KindLDAP, "xpath": KindXPath,
	"nosql": KindNoSQL, "log": KindLog, "redirect": KindRedirect,
	"template": KindTemplate, "deserialization": KindDeserialization,
	"header": KindHeader,
}

// ParseSinkKind maps a rule's sink_kind string to a SinkKind. "none" and ""
// return (KindNone, true) and (KindNone, false) respectively; an unknown
// name returns (KindNone, false).
func ParseSinkKind(s string) (SinkKind, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "none" {
		return KindNone, true
	}
	k, ok := sinkKindNames[s]
	if !ok {
		return KindNone, false
	}
	return k, true
}

// ValidSinkKindName reports whether s is an accepted sink_kind value.
func ValidSinkKindName(s string) bool {
	_, ok := ParseSinkKind(s)
	return ok
}

// Has reports whether k is in the set. KindNone is never in a set.
func (s SinkKindSet) Has(k SinkKind) bool {
	if k >= 15 {
		return false
	}
	return s&(1<<k) != 0
}

// Set builds a SinkKindSet from kinds.
func Set(kinds ...SinkKind) SinkKindSet {
	var s SinkKindSet
	for _, k := range kinds {
		if k < 15 {
			s |= 1 << k
		}
	}
	return s
}

// Sanitizer is one catalogue entry.
type Sanitizer struct {
	ID string
	// Lang is the language the entry applies to; JavaScript entries are
	// registered for TypeScript as well.
	Lang core.Language
	// Callee is anchored over the whole callee text ("html.escape"); nil for
	// a non-call form such as a PHP cast.
	Callee *regexp.Regexp
	Kinds  SinkKindSet
	// Cast marks a numeric conversion (all kinds).
	Cast bool

	// scan finds the call, or cast form, inside expression text; its match
	// ends at the opening parenthesis for a call.
	scan *regexp.Regexp
	// castForm is true when scan matches a complete expression with no
	// parenthesised argument list (PHP "(int)$x").
	castForm bool
}

// Residual describes an assignment whose value is NOT tainted because a
// sanitizer neutralized it, but only for the kinds in Except. For any other
// sink kind the value must still be treated as tainted.
type Residual struct {
	Except SinkKindSet
	// Weak is true when the sanitized operand was only parameter-seeded taint.
	Weak bool
}

// Options configures BuildContextWithOptions.
type Options struct {
	// Legacy keeps the pre-Phase-1 verdicts: any sanitizer-looking call on the
	// right-hand side clears taint for every sink.
	Legacy bool
	// XFile is the cross-file view of the file being analysed (Phase 2). Nil
	// means cross-file analysis is off and every hook is skipped; Legacy also
	// disables it.
	XFile xfile.FileView
}

// catalogue is the full sanitizer table, built once.
var catalogue []Sanitizer

// byLang indexes catalogue by language.
var byLang = map[core.Language][]Sanitizer{}

func call(name string) (callee, scan *regexp.Regexp) {
	callee = regexp.MustCompile(`^(?:` + name + `)$`)
	scan = regexp.MustCompile(`(?:^|[^\w$.])(?:` + name + `)\s*\(`)
	return
}

func add(lang core.Language, id, name string, kinds SinkKindSet, cast bool) {
	c, s := call(name)
	catalogue = append(catalogue, Sanitizer{ID: id, Lang: lang, Callee: c, Kinds: kinds, Cast: cast, scan: s})
}

func addJS(id, name string, kinds SinkKindSet, cast bool) {
	add(core.LangJavaScript, id, name, kinds, cast)
	add(core.LangTypeScript, id, name, kinds, cast)
}

func init() {
	html := Set(KindHTML)
	urlish := Set(KindURL, KindHTML)

	// Python
	py := core.LangPython
	add(py, "py.cast", `int|float|bool|uuid\.UUID|decimal\.Decimal|Decimal`, AllKinds, true)
	add(py, "py.html.escape", `html\.escape|markupsafe\.escape|bleach\.clean`, html, false)
	add(py, "py.shell.quote", `shlex\.quote|pipes\.quote`, Set(KindShell), false)
	add(py, "py.path.basename", `os\.path\.basename|secure_filename|werkzeug\.utils\.secure_filename`, Set(KindPath), false)
	add(py, "py.url.quote", `urllib\.parse\.quote(?:_plus)?|urllib\.quote(?:_plus)?`, urlish, false)

	// JavaScript / TypeScript
	addJS("js.cast", `Number|parseInt|parseFloat|Boolean`, AllKinds, true)
	addJS("js.html", `DOMPurify\.sanitize|sanitizeHtml|filterXSS|escapeHtml|_\.escape|validator\.escape|he\.encode`, html, false)
	addJS("js.encodeURIComponent", `encodeURIComponent`, Set(KindURL, KindHTML, KindRedirect, KindHeader, KindLog), false)
	addJS("js.path.basename", `path\.basename`, Set(KindPath), false)
	addJS("js.shell.quote", `quote|shellQuote|shell-quote\.quote`, Set(KindShell), false)
	addJS("js.shell.escape", `shellEscape|shellescape`, Set(KindShell), false)
	// WP7b: an inline zod schema that can only produce a number, a boolean or
	// one of a list of constants (schemas bound to a name are judged per file,
	// see schemaEntries). Anything else, a plain z.string() included, is not a
	// sanitiser.
	addJS("js.zod.inline", `z\s*\.\s*(?:number|boolean)\(\s*\)(?:\s*\.\s*(?:int|min|max|gt|gte|lt|lte|positive|negative|nonnegative|nonpositive|multipleOf|finite|safe)\([^()]*\))*\s*\.\s*(?:parse|parseAsync)|z\s*\.\s*(?:enum|nativeEnum)\([^()]*\)\s*\.\s*(?:parse|parseAsync)`, AllKinds, true)
	addJS("js.sql.escape", `(?:mysql|pool|connection|conn|db|SqlString)\.escape`, Set(KindSQL), false)

	// Java
	jv := core.LangJava
	add(jv, "java.cast", `Integer\.(?:parseInt|valueOf)|Long\.(?:parseLong|valueOf)|Double\.(?:parseDouble|valueOf)|Float\.parseFloat|UUID\.fromString|Boolean\.parseBoolean`, AllKinds, true)
	add(jv, "java.html", `(?:[\w$]+\.)*(?:StringEscapeUtils\.escapeHtml4|StringEscapeUtils\.escapeHtml|Encode\.forHtml\w*|HtmlUtils\.htmlEscape)`, html, false)
	add(jv, "java.esapi.sql", `\w*[eE]sapi\w*\.encodeForSQL|ESAPI\.encoder\(\)\.encodeForSQL`, Set(KindSQL), false)
	add(jv, "java.esapi.ldap", `ESAPI\.encoder\(\)\.encodeForLDAP|\w*[eE]sapi\w*\.encodeForLDAP`, Set(KindLDAP), false)
	add(jv, "java.esapi.xpath", `ESAPI\.encoder\(\)\.encodeForXPath|\w*[eE]sapi\w*\.encodeForXPath`, Set(KindXPath), false)
	add(jv, "java.path.getname", `FilenameUtils\.getName`, Set(KindPath), false)
	add(jv, "java.url.encode", `URLEncoder\.encode`, urlish, false)

	// C#
	cs := core.LangCSharp
	add(cs, "cs.cast", `int\.Parse|Int32\.Parse|long\.Parse|Int64\.Parse|Guid\.Parse|Convert\.ToInt32|Convert\.ToInt64`, AllKinds, true)
	add(cs, "cs.html", `HttpUtility\.HtmlEncode|WebUtility\.HtmlEncode|HttpUtility\.HtmlAttributeEncode|Encoder\.Default\.Encode|HtmlEncoder\.Default\.Encode`, html, false)
	add(cs, "cs.path.getfilename", `Path\.GetFileName`, Set(KindPath), false)
	add(cs, "cs.url.escape", `Uri\.EscapeDataString`, urlish, false)

	// Go
	g := core.LangGo
	add(g, "go.html", `html\.EscapeString|template\.HTMLEscapeString`, html, false)
	add(g, "go.path.base", `filepath\.Base`, Set(KindPath), false)
	add(g, "go.url.escape", `url\.QueryEscape`, urlish, false)

	// PHP
	p := core.LangPHP
	add(p, "php.cast", `intval|floatval`, AllKinds, true)
	catalogue = append(catalogue, Sanitizer{
		ID: "php.cast.expr", Lang: p, Kinds: AllKinds, Cast: true, castForm: true,
		scan: regexp.MustCompile(`\(\s*(?:int|integer|float|double)\s*\)\s*\$\w+(?:\s*\[[^\]]*\])*`),
	})
	add(p, "php.html", `htmlspecialchars|htmlentities`, html, false)
	add(p, "php.shell.escape", `escapeshellarg`, Set(KindShell), false)
	add(p, "php.path.basename", `basename`, Set(KindPath), false)
	add(p, "php.url.encode", `urlencode|rawurlencode`, urlish, false)

	for _, s := range catalogue {
		byLang[s.Lang] = append(byLang[s.Lang], s)
	}
}

// SanitizersFor returns the catalogue entries for lang.
func SanitizersFor(lang core.Language) []Sanitizer { return byLang[lang] }

// CatalogueCovers reports whether callee (full callee text) is a catalogue
// sanitizer for lang whose kinds include kind (or all kinds).
func CatalogueCovers(lang core.Language, callee string, kind SinkKind, kinded bool) bool {
	for _, s := range byLang[lang] {
		if s.Callee == nil || !s.Callee.MatchString(callee) {
			continue
		}
		if s.Kinds == AllKinds || (kinded && s.Kinds.Has(kind)) {
			return true
		}
	}
	return false
}

// stripSanitizerCalls blanks every catalogue sanitizer call in text (through
// its balanced closing parenthesis) and returns the stripped text, the
// intersection of the matched entries' kinds, the text that was blanked (the
// sanitized operands), and whether anything matched. With no match it
// returns text unchanged and ok false.
func stripSanitizerCalls(text string, entries []Sanitizer) (stripped string, kinds SinkKindSet, removed string, ok bool) {
	if text == "" || len(entries) == 0 {
		return text, 0, "", false
	}
	type span struct {
		lo, hi int
		kinds  SinkKindSet
	}
	var spans []span
	for _, e := range entries {
		if e.scan == nil {
			continue
		}
		for _, loc := range e.scan.FindAllStringIndex(text, -1) {
			lo, hi := loc[0], loc[1]
			// Skip the boundary character the pattern consumed.
			if !e.castForm && lo < hi && !isNameStart(text[lo]) {
				lo++
			}
			if !e.castForm {
				end := closingParen(text, hi-1)
				if end < 0 {
					end = len(text) - 1
				}
				hi = end + 1
			} else if lo < hi && !strings.HasPrefix(text[lo:], "(") {
				lo++
			}
			spans = append(spans, span{lo, hi, e.Kinds})
		}
	}
	if len(spans) == 0 {
		return text, 0, "", false
	}
	// Outermost spans win: sort by start, drop spans nested in an earlier one.
	for i := 1; i < len(spans); i++ {
		for j := i; j > 0 && spans[j].lo < spans[j-1].lo; j-- {
			spans[j], spans[j-1] = spans[j-1], spans[j]
		}
	}
	b := []byte(text)
	var rem strings.Builder
	kinds = AllKinds
	covered := 0
	for _, s := range spans {
		if s.lo < covered {
			continue
		}
		covered = s.hi
		kinds &= s.kinds
		rem.WriteString(text[s.lo:s.hi])
		rem.WriteByte(' ')
		for i := s.lo; i < s.hi && i < len(b); i++ {
			b[i] = ' '
		}
	}
	return string(b), kinds, rem.String(), true
}

func isNameStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

var identToken = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
