package taint

import (
	"strings"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func TestParseSinkKind(t *testing.T) {
	for _, name := range []string{"sql", "shell", "path", "html", "url", "code", "ldap", "xpath", "nosql", "log", "redirect", "template", "deserialization", "header"} {
		k, ok := ParseSinkKind(name)
		if !ok || k == KindNone {
			t.Errorf("ParseSinkKind(%q) = %v, %v", name, k, ok)
		}
	}
	if k, ok := ParseSinkKind("none"); !ok || k != KindNone {
		t.Errorf("none: got %v, %v", k, ok)
	}
	if _, ok := ParseSinkKind("bogus"); ok {
		t.Error("bogus accepted")
	}
	if AllKinds.Has(KindNone) || Set(KindHTML).Has(KindShell) || !Set(KindHTML).Has(KindHTML) {
		t.Error("SinkKindSet.Has wrong")
	}
}

// TestCatalogue_StripTable covers one representative call per language: the
// call is blanked, the kinds are as catalogued, and a sibling operand survives.
func TestCatalogue_StripTable(t *testing.T) {
	html, shell := Set(KindHTML), Set(KindShell)
	cases := []struct {
		lang      core.Language
		text      string
		kinds     SinkKindSet
		leftover  string // substring that must survive stripping
		sanitized string // substring that must be blanked
	}{
		{core.LangPython, `int(x)`, AllKinds, "", "int(x)"},
		{core.LangPython, `"ls " + shlex.quote(x)`, shell, `"ls "`, "shlex.quote"},
		{core.LangPython, `html.escape(x) + y`, html, "y", "html.escape"},
		{core.LangPython, `os.path.basename(x)`, Set(KindPath), "", "basename"},
		{core.LangPython, `urllib.parse.quote_plus(x)`, Set(KindURL, KindHTML), "", "quote_plus"},
		{core.LangJavaScript, `parseInt(req.query.n, 10)`, AllKinds, "", "parseInt"},
		{core.LangTypeScript, `"/a?" + encodeURIComponent(q)`, Set(KindURL, KindHTML, KindRedirect, KindHeader, KindLog), `"/a?"`, "encodeURIComponent"},
		{core.LangJavaScript, `DOMPurify.sanitize(x)`, html, "", "DOMPurify"},
		{core.LangJavaScript, `mysql.escape(x)`, Set(KindSQL), "", "mysql.escape"},
		{core.LangJava, `Integer.parseInt(s)`, AllKinds, "", "parseInt"},
		{core.LangJava, `Encode.forHtmlContent(s)`, html, "", "Encode"},
		{core.LangJava, `ESAPI.encoder().encodeForLDAP(s)`, Set(KindLDAP), "", "encodeForLDAP"},
		{core.LangCSharp, `int.Parse(s)`, AllKinds, "", "int.Parse"},
		{core.LangCSharp, `Uri.EscapeDataString(s)`, Set(KindURL, KindHTML), "", "EscapeDataString"},
		{core.LangGo, `html.EscapeString(s)`, html, "", "EscapeString"},
		{core.LangGo, `filepath.Base(p)`, Set(KindPath), "", "Base"},
		{core.LangPHP, `intval($x)`, AllKinds, "", "intval"},
		{core.LangPHP, `(int)$x`, AllKinds, "", "(int)"},
		{core.LangPHP, `escapeshellarg($x) . $y`, shell, "$y", "escapeshellarg"},
	}
	for _, c := range cases {
		stripped, kinds, removed, ok := stripSanitizerCalls(c.text, SanitizersFor(c.lang))
		if !ok {
			t.Errorf("%s %q: no sanitizer matched", c.lang, c.text)
			continue
		}
		if kinds != c.kinds {
			t.Errorf("%s %q: kinds %#x, want %#x", c.lang, c.text, kinds, c.kinds)
		}
		if strings.Contains(stripped, c.sanitized) {
			t.Errorf("%s %q: %q survived stripping: %q", c.lang, c.text, c.sanitized, stripped)
		}
		if c.leftover != "" && !strings.Contains(stripped, c.leftover) {
			t.Errorf("%s %q: sibling %q lost: %q", c.lang, c.text, c.leftover, stripped)
		}
		if !strings.Contains(removed, c.sanitized) {
			t.Errorf("%s %q: removed text %q lacks %q", c.lang, c.text, removed, c.sanitized)
		}
	}
}

// TestCatalogue_AnchoredCallee: a name that merely ends in a sanitizer name is
// not that sanitizer (print( is not int(, self.int( is not int().
func TestCatalogue_AnchoredCallee(t *testing.T) {
	for _, text := range []string{`print(x)`, `self.int(x)`, `myint(x)`, `os.system(x)`, `x.format()`} {
		if _, _, _, ok := stripSanitizerCalls(text, SanitizersFor(core.LangPython)); ok {
			t.Errorf("%q wrongly matched a sanitizer", text)
		}
	}
	if CatalogueCovers(core.LangPython, "html.escape", KindShell, true) {
		t.Error("html.escape must not cover shell")
	}
	if !CatalogueCovers(core.LangPython, "int", KindShell, true) || !CatalogueCovers(core.LangPython, "int", KindNone, false) {
		t.Error("int must cover every kind, even for a rule with no kind")
	}
	if CatalogueCovers(core.LangPython, "html.escape", KindNone, false) {
		t.Error("kind-specific sanitizer must not cover a rule with no kind")
	}
}

func TestCatalogue_BalancedParens(t *testing.T) {
	stripped, _, _, ok := stripSanitizerCalls(`shlex.quote(f(a, (b)))+ tail`, SanitizersFor(core.LangPython))
	if !ok || !strings.Contains(stripped, "tail") || strings.Contains(stripped, "f(") {
		t.Errorf("unbalanced strip: %q", stripped)
	}
}

func TestCatalogue_IntersectionOfKinds(t *testing.T) {
	_, kinds, _, ok := stripSanitizerCalls(`html.escape(a) + os.path.basename(b)`, SanitizersFor(core.LangPython))
	if !ok || kinds != 0 {
		t.Errorf("html ∩ path should be empty, got %#x", kinds)
	}
}
