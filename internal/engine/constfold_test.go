//go:build cgo

package engine_test

import (
	"context"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/engine"
	jsparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	pythonparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
)

// matchFoldSource is matchJS/matchPy plus MatchContext.Source, which the
// constant-object fold needs to prove a member is never written.
func matchFoldSource(t *testing.T, idx *engine.RuleIndex, lang, src string, legacy bool) []engine.MatchResult {
	t.Helper()
	var err error
	var ar *analyzer.AnalysisResult
	if lang == "py" {
		f, _, berr := pythonparser.NewIRBuilder().Build("t.py", []byte(src))
		if berr != nil {
			t.Fatal(berr)
		}
		ar, err = analyzer.NewWithOptions(analyzer.Options{Legacy: legacy}).Analyze(context.Background(), f)
	} else {
		f, _, berr := jsparser.NewIRBuilder().Build("t.js", []byte(src))
		if berr != nil {
			t.Fatal(berr)
		}
		ar, err = analyzer.NewWithOptions(analyzer.Options{Legacy: legacy}).Analyze(context.Background(), f)
	}
	if err != nil {
		t.Fatal(err)
	}
	res, err := engine.NewWithOptions(engine.Options{Legacy: legacy}).Match(context.Background(),
		&engine.MatchContext{Index: idx, File: ar, Source: []byte(src)})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestConstFold_TernaryOfConstantsRedirect(t *testing.T) {
	idx := loadJSRules(t)
	safe := "function f(req, res) {\n  const user = req.body.account;\n  res.redirect(user.isAdmin ? '/benefits' : '/dashboard');\n}\n"
	assigned := "function f(req, res) {\n  const user = req.body.account;\n  const dest = user.isAdmin ? '/a' : '/b';\n  res.redirect(dest);\n}\n"
	taintedBranch := "function f(req, res) {\n  const next = req.query.next;\n  res.redirect(req.body.ok ? next : '/');\n}\n"
	nested := "function f(req, res) {\n  const next = req.query.next;\n  res.redirect(req.body.a ? '/x' : (req.body.b ? next : '/y'));\n}\n"
	if hasRule(matchFoldSource(t, idx, "js", safe, false), "ZS-JS-015") {
		t.Error("a conditional of two constants must not fire, whatever its condition holds")
	}
	if hasRule(matchFoldSource(t, idx, "js", assigned, false), "ZS-JS-015") {
		t.Error("a local assigned a conditional of constants is constant")
	}
	if !hasRule(matchFoldSource(t, idx, "js", taintedBranch, false), "ZS-JS-015") {
		t.Error("a tainted branch must keep the finding")
	}
	if !hasRule(matchFoldSource(t, idx, "js", nested, false), "ZS-JS-015") {
		t.Error("a tainted branch of a nested conditional must keep the finding")
	}
	if !hasRule(matchFoldSource(t, idx, "js", safe, true), "ZS-JS-015") {
		t.Error("legacy precision has no fold, so it still fires")
	}
}

func TestConstFold_ConstObjectMember(t *testing.T) {
	idx := loadJSRules(t)
	head := "const Route = { START: { hash: '#/lesson/intro' } };\nfunction parse(hash) { return hash; }\n"
	safe := head + "function go() { window.location.replace(Route.START.hash); }\n"
	mutated := head + "function go() {\n  Route.START.hash = window.location.search;\n  window.location.replace(Route.START.hash);\n}\n"
	assignedSub := head + "function go() {\n  const s = Route.START;\n  s.hash = window.location.search;\n  window.location.replace(Route.START.hash);\n}\n"
	passed := head + "function go() {\n  patch(Route);\n  window.location.replace(Route.START.hash);\n}\n"
	if hasRule(matchFoldSource(t, idx, "js", safe, false), "ZS-JS-051") {
		t.Error("a member chain into an unwritten const object literal is constant")
	}
	for name, src := range map[string]string{"mutated": mutated, "aliased sub-object": assignedSub, "passed away": passed} {
		if !hasRule(matchFoldSource(t, idx, "js", src, false), "ZS-JS-051") {
			t.Errorf("%s: a possibly mutated constant must stay tainted", name)
		}
	}
	if !hasRule(matchFoldSource(t, idx, "js", safe, true), "ZS-JS-051") {
		t.Error("legacy precision has no fold, so it still fires")
	}
}

func TestConstFold_FlaskUrlFor(t *testing.T) {
	_, idx := loadPythonRules(t)
	head := "from flask import redirect, request, url_for\n\n\ndef view():\n"
	safe := head + "    name = request.form.get('t')\n    return redirect(url_for('show', filename=name))\n"
	dynamic := head + "    ep = request.args.get('to')\n    return redirect(url_for(ep))\n"
	concat := head + "    return redirect(url_for('show') + request.args.get('tail'))\n"
	if hasRule(matchFoldSource(t, idx, "py", safe, false), "ZS-PY-028") {
		t.Error("redirect(url_for('<literal>', ...)) is an internal route")
	}
	if !hasRule(matchFoldSource(t, idx, "py", dynamic, false), "ZS-PY-028") {
		t.Error("a non-literal endpoint must keep the finding")
	}
	if !hasRule(matchFoldSource(t, idx, "py", concat, false), "ZS-PY-028") {
		t.Error("a tainted suffix after url_for must keep the finding")
	}
	if !hasRule(matchFoldSource(t, idx, "py", safe, true), "ZS-PY-028") {
		t.Error("legacy precision has no fold, so it still fires")
	}
}

func TestConstFold_SanitizedWrapperOpen(t *testing.T) {
	_, idx := loadPythonRules(t)
	head := "import os\nimport tempfile\n\n\ndef _sanitize_username(u):\n    return u\n\n\n"
	safe := head + "def lock(username):\n    path = os.path.join(tempfile.gettempdir(), f'lab-{_sanitize_username(username)}.lock')\n    with open(path, 'w') as fh:\n        fh.write('1')\n"
	raw := head + "def lock(username):\n    path = os.path.join(tempfile.gettempdir(), f'lab-{username}.lock')\n    with open(path, 'w') as fh:\n        fh.write('1')\n"
	bare := "def read(user_path):\n    with open(user_path) as fh:\n        return fh.read()\n"
	if hasRule(matchFoldSource(t, idx, "py", safe, false), "ZS-PY-008") {
		t.Error("a path built around a sanitiser helper in the temp dir is not reported")
	}
	if !hasRule(matchFoldSource(t, idx, "py", raw, false), "ZS-PY-008") {
		t.Error("the same path without the sanitiser must still fire")
	}
	if !hasRule(matchFoldSource(t, idx, "py", bare, false), "ZS-PY-008") {
		t.Error("a bare parameter path must still fire")
	}
	if !hasRule(matchFoldSource(t, idx, "py", safe, true), "ZS-PY-008") {
		t.Error("legacy precision has no sanitiser fold, so it still fires")
	}
}

// A module-level name bound once to an interpolated string is not a constant:
// moduleConstants records it, the fold must not trust it.
func TestConstFold_InterpolatedModuleStringIsNotConstant(t *testing.T) {
	_, idx := loadPythonRules(t)
	src := "import ldap3\nfrom flask import request\n\nconn = ldap3.Connection(ldap3.Server('ldap://h'))\nusername = request.args.get('username', '')\nsearch_filter = f\"(uid={username})\"\nconn.search('dc=example,dc=com', search_filter)\n"
	if !hasRule(matchFoldSource(t, idx, "py", src, false), "ZS-PY-044") {
		t.Error("a module-level f-string built from a request value must stay tainted")
	}
}
