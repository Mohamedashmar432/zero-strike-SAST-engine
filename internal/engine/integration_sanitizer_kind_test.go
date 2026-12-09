//go:build cgo

package engine_test

import (
	"context"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/engine"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	csparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/csharp"
	jsparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	pythonparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
)

// Per-sink-kind sanitizer integration tests (WP7), mirroring the twin group C
// cases with real parsers. Each is tested in both directions and in legacy mode.

func matchIR(t *testing.T, idx *engine.RuleIndex, f *ir.IRFile, legacy bool) []engine.MatchResult {
	t.Helper()
	ar, err := analyzer.NewWithOptions(analyzer.Options{Legacy: legacy}).Analyze(context.Background(), f)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	res, err := engine.NewWithOptions(engine.Options{Legacy: legacy}).Match(context.Background(), &engine.MatchContext{Index: idx, File: ar})
	if err != nil {
		t.Fatalf("match: %v", err)
	}
	return res
}

func matchPy(t *testing.T, idx *engine.RuleIndex, src string, legacy bool) []engine.MatchResult {
	t.Helper()
	f, _, err := pythonparser.NewIRBuilder().Build("test.py", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return matchIR(t, idx, f, legacy)
}

func matchJS(t *testing.T, idx *engine.RuleIndex, src string, legacy bool) []engine.MatchResult {
	t.Helper()
	f, _, err := jsparser.NewIRBuilder().Build("test.js", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return matchIR(t, idx, f, legacy)
}

const pyShellHead = "import subprocess, shlex, html\nfrom flask import request\n\ndef run():\n    x = request.args.get('x', '')\n"

func TestSanitizerKind_PythonShell(t *testing.T) {
	_, idx := loadPythonRules(t)
	cases := []struct {
		name, body string
		want       bool
	}{
		{"int cast safe", "    x = int(x)\n    return subprocess.check_output('ls ' + x, shell=True)\n", false},
		{"shlex.quote safe", "    x = shlex.quote(x)\n    return subprocess.check_output('ls ' + x, shell=True)\n", false},
		{"html.escape is the wrong kind", "    x = html.escape(x)\n    return subprocess.check_output('ls ' + x, shell=True)\n", true},
		{"partially quoted args", "    a = shlex.quote(request.args.get('a', ''))\n    return subprocess.check_output('echo %s %s' % (a, x), shell=True)\n", true},
		{"unsanitized", "    return subprocess.check_output('ls ' + x, shell=True)\n", true},
	}
	for _, c := range cases {
		got := hasRule(matchPy(t, idx, pyShellHead+c.body, false), "ZS-PY-031")
		if got != c.want {
			t.Errorf("%s: fired=%v want %v", c.name, got, c.want)
		}
	}
}

func TestSanitizerKind_PythonLegacyKeepsUniversalHTMLEscape(t *testing.T) {
	_, idx := loadPythonRules(t)
	src := pyShellHead + "    x = html.escape(x)\n    return subprocess.check_output('ls ' + x, shell=True)\n"
	if hasRule(matchPy(t, idx, src, true), "ZS-PY-031") {
		t.Error("legacy mode must keep treating html.escape as a universal sanitizer")
	}
}

func TestSanitizerKind_JSExecParseInt(t *testing.T) {
	idx := loadJSRules(t)
	safe := "const cp = require('child_process');\nfunction tail(req, res) {\n  const lines = parseInt(req.query.lines, 10);\n  cp.execSync('tail -n ' + lines);\n}\n"
	vuln := "const cp = require('child_process');\nfunction tail(req, res) {\n  const lines = req.query.lines;\n  cp.execSync('tail -n ' + lines);\n}\n"
	if hasRule(matchJS(t, idx, safe, false), "ZS-JS-045") {
		t.Error("parseInt result must be safe for a command sink")
	}
	if !hasRule(matchJS(t, idx, vuln, false), "ZS-JS-045") {
		t.Error("unsanitized value must still reach the command sink")
	}
}

func TestSanitizerKind_JSInlineEncodeURIComponent(t *testing.T) {
	idx := loadJSRules(t)
	// redirect: covered by encodeURIComponent
	safe := "function f(req, res) {\n  const back = req.query.next;\n  res.redirect('/login?r=' + encodeURIComponent(back));\n}\n"
	vuln := "function f(req, res) {\n  const back = req.query.next;\n  res.redirect(back);\n}\n"
	if hasRule(matchJS(t, idx, safe, false), "ZS-JS-015") {
		t.Error("inline encodeURIComponent must clear the redirect argument")
	}
	if !hasRule(matchJS(t, idx, vuln, false), "ZS-JS-015") {
		t.Error("plain redirect of a tainted value must still fire")
	}
	if !hasRule(matchJS(t, idx, safe, true), "ZS-JS-015") {
		t.Error("legacy mode has no inline sanitizer check, so it still fires")
	}
	// sibling argument that is tainted is not cleared by the wrapped one.
	sib := "function f(req, res) {\n  const a = req.query.a;\n  const b = req.query.b;\n  res.redirect(encodeURIComponent(a) + b);\n}\n"
	if !hasRule(matchJS(t, idx, sib, false), "ZS-JS-015") {
		t.Error("an unwrapped tainted operand must keep the finding")
	}
}

func TestSanitizerKind_CSharpIntParseToSqlCommand(t *testing.T) {
	idx := loadCSharpRules(t)
	build := func(src string) []engine.MatchResult {
		f, _, err := csparser.NewIRBuilder().Build("t.cs", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		return matchIR(t, idx, f, false)
	}
	head := "using System.Data.SqlClient;\npublic class C { public void Get(SqlConnection conn) {\n"
	if hasRule(build(head+"int id = int.Parse(Request.Query[\"id\"]);\nvar cmd = new SqlCommand(\"SELECT * FROM U WHERE Id = \" + id, conn);\n}}"), "ZS-CS-002") {
		t.Error("int.Parse result must be safe for SqlCommand")
	}
	if !hasRule(build(head+"var id = Request.QueryString[\"id\"];\nvar cmd = new SqlCommand(\"SELECT * FROM U WHERE Id = \" + id, conn);\n}}"), "ZS-CS-002") {
		t.Error("unparsed value must still reach SqlCommand")
	}
}
