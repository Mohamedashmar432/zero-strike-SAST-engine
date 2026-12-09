//go:build cgo

package engine_test

import (
	"context"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/engine"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	javaparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/java"
	jsparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	pythonparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
)

// Branch-edge guard tests (WP9). Every case runs through the real parser and
// rule set with MatchContext.Source set, exactly as the scanner does.

type guardMode int

const (
	modeDefault guardMode = iota
	modeNilSource
	modeLegacy
)

func matchGuarded(t *testing.T, idx *engine.RuleIndex, f *ir.IRFile, src string, mode guardMode) []engine.MatchResult {
	t.Helper()
	legacy := mode == modeLegacy
	ar, err := analyzer.NewWithOptions(analyzer.Options{Legacy: legacy}).Analyze(context.Background(), f)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	mc := &engine.MatchContext{Index: idx, File: ar, Source: []byte(src)}
	if mode == modeNilSource {
		mc.Source = nil
	}
	res, err := engine.NewWithOptions(engine.Options{Legacy: legacy}).Match(context.Background(), mc)
	if err != nil {
		t.Fatalf("match: %v", err)
	}
	return res
}

type guardCase struct {
	name string
	src  string
	want bool // the rule still fires
}

const pyG = "import re, subprocess\nfrom flask import request, abort\n\nALLOWED = {'status', 'uptime'}\nMUTATED = {'a'}\nMUTATED.add('b')\n\n\ndef run():\n    x = request.args.get('x', '')\n    debug = request.args.get('d')\n"

func runPyGuards(t *testing.T, cases []guardCase, rule string) {
	_, idx := loadPythonRules(t)
	for _, c := range cases {
		src := pyG + c.src
		f, _, err := pythonparser.NewIRBuilder().Build("t.py", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasRule(matchGuarded(t, idx, f, src, modeDefault), rule); got != c.want {
			t.Errorf("%s: fired=%v want %v", c.name, got, c.want)
		}
	}
}

func TestGuards_Python(t *testing.T) {
	sink := "    return subprocess.check_output('ls ' + x, shell=True)\n"
	runPyGuards(t, []guardCase{
		{"isdigit then", "    if x.isdigit():\n    " + sink, false},
		{"isdecimal then", "    if x.isdecimal():\n    " + sink, false},
		{"not isdigit abort", "    if not x.isdigit():\n        abort(400)\n" + sink, false},
		{"not isdigit return", "    if not x.isdigit():\n        return 'bad'\n" + sink, false},
		{"not isdigit raise", "    if not x.isdigit():\n        raise ValueError('no')\n" + sink, false},
		{"in const name", "    if x in ALLOWED:\n    " + sink, false},
		{"not in const name return", "    if x not in ALLOWED:\n        return 'no'\n" + sink, false},
		{"not x in const", "    if not x in ALLOWED:\n        return 'no'\n" + sink, false},
		{"in literal tuple", "    if x in ('a', 'b'):\n    " + sink, false},
		{"fullmatch reject", "    if not re.fullmatch(r'[a-z0-9_]+', x):\n        abort(400)\n" + sink, false},
		{"fullmatch then", "    if re.fullmatch(r'\\w+', x):\n    " + sink, false},
		{"fullmatch is not None", "    if re.fullmatch(r'[a-z]+', x) is not None:\n    " + sink, false},
		{"match with Z anchor", "    if re.match(r'^[a-z]+\\Z', x):\n    " + sink, false},
		{"eq literal", "    if x == 'status':\n    " + sink, false},
		{"parenthesised condition", "    if (x.isdigit()):\n    " + sink, false},
		{"nested then keeps guard", "    if x.isdigit():\n        if debug:\n            return subprocess.check_output('ls ' + x, shell=True)\n", false},
		{"guard before a loop", "    if not x.isdigit():\n        abort(400)\n    for i in range(2):\n    " + sink, false},

		// Negative controls: every one must stay tainted.
		{"unrelated condition", "    if x:\n    " + sink, true},
		{"different variable", "    if debug.isdigit():\n    " + sink, true},
		{"sink in else branch", "    if x.isdigit():\n        return 'ok'\n    else:\n    " + sink, true},
		{"sink after the guard if", "    if x.isdigit():\n        return 'ok'\n" + sink, true},
		{"reassigned after guard (early return)", "    if not x.isdigit():\n        abort(400)\n    x = request.args.get('y', '')\n" + sink, true},
		{"reassigned inside then", "    if x.isdigit():\n        x = request.args.get('y', '')\n    " + sink, true},
		{"tuple reassign after guard", "    if not x.isdigit():\n        abort(400)\n    x, y = request.args.get('a'), 1\n" + sink, true},
		{"augmented after guard", "    if not x.isdigit():\n        abort(400)\n    x += request.args.get('y', '')\n" + sink, true},
		{"compound or", "    if not (x.isdigit() or debug):\n        abort(400)\n" + sink, true},
		{"compound and then", "    if x.isdigit() and debug:\n    " + sink, true},
		{"or in positive condition", "    if x.isdigit() or debug:\n    " + sink, true},
		{"early return not exiting", "    if not x.isdigit():\n        print('bad')\n" + sink, true},
		{"early return with else", "    if not x.isdigit():\n        abort(400)\n    else:\n        pass\n" + sink, true},
		{"elif chain is deferred", "    if debug:\n        pass\n    elif x.isdigit():\n    " + sink, true},
		{"mutated table is not a constant", "    if x in MUTATED:\n    " + sink, true},
		{"unknown name is not a constant", "    if x in OTHER:\n    " + sink, true},
		{"substring membership", "    if x in ('abc'):\n    " + sink, true},
		{"re.match dollar only", "    if re.match(r'^[a-z]+$', x):\n    " + sink, true},
		{"unsafe class", "    if re.fullmatch(r'[a-z;]+', x):\n    " + sink, true},
		{"guard on a nested function boundary", "    def inner():\n    " + sink + "    if x.isdigit():\n        pass\n", true},
		{"loop reassigns after the sink", "    for i in range(2):\n        if x.isdigit():\n            pass\n    if not x.isdigit():\n        abort(400)\n    for i in range(2):\n        subprocess.check_output('ls ' + x, shell=True)\n        x = request.args.get('z')\n", true},
	}, "ZS-PY-031")
}

func TestGuards_OffWithoutSourceAndUnderLegacy(t *testing.T) {
	_, idx := loadPythonRules(t)
	src := pyG + "    if not x.isdigit():\n        abort(400)\n    return subprocess.check_output('ls ' + x, shell=True)\n"
	f, _, err := pythonparser.NewIRBuilder().Build("t.py", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]guardMode{"nil source": modeNilSource, "legacy": modeLegacy} {
		if !hasRule(matchGuarded(t, idx, f, src, mode), "ZS-PY-031") {
			t.Errorf("%s: guard must be off", name)
		}
	}
	if hasRule(matchGuarded(t, idx, f, src, modeDefault), "ZS-PY-031") {
		t.Errorf("default mode: guard should clean the sink")
	}
}

func TestGuards_PythonConstTableLookup(t *testing.T) {
	head := "import subprocess\nfrom flask import request\n\nCMDS = {'a': 'ls', 'b': 'pwd'}\nBAD = {'a': 'ls'}\nBAD['b'] = 'id'\n\n\ndef run():\n    x = request.args.get('x', '')\n"
	_, idx := loadPythonRules(t)
	for _, c := range []guardCase{
		{"subscript", "    return subprocess.check_output(CMDS[x], shell=True)\n", false},
		{"get", "    return subprocess.check_output(CMDS.get(x), shell=True)\n", false},
		{"get with literal default", "    return subprocess.check_output(CMDS.get(x, 'ls'), shell=True)\n", false},
		{"get with tainted default", "    return subprocess.check_output(CMDS.get('a', x), shell=True)\n", true},
		{"mutated table", "    return subprocess.check_output(BAD[x], shell=True)\n", true},
		{"table plus raw key", "    return subprocess.check_output(CMDS[x] + x, shell=True)\n", true},
		{"not a table", "    return subprocess.check_output(other[x], shell=True)\n", true},
	} {
		src := head + c.src
		f, _, err := pythonparser.NewIRBuilder().Build("t.py", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasRule(matchGuarded(t, idx, f, src, modeDefault), "ZS-PY-031"); got != c.want {
			t.Errorf("%s: fired=%v want %v", c.name, got, c.want)
		}
	}
}

func TestGuards_JavaScript(t *testing.T) {
	idx := loadJSRules(t)
	head := "const { execSync } = require('child_process');\nconst ALLOWED = ['status', 'uptime'];\n\nfunction run(req, res) {\n  const cmd = req.query.cmd;\n  const other = req.query.other;\n"
	cases := []guardCase{
		{"includes then", "  if (ALLOWED.includes(cmd)) {\n    res.send(execSync('svc ' + cmd));\n  }\n}\n", false},
		{"not includes return", "  if (!ALLOWED.includes(cmd)) {\n    return res.status(400).send('no');\n  }\n  res.send(execSync('svc ' + cmd));\n}\n", false},
		{"inline array includes", "  if (['a', 'b'].includes(cmd)) {\n    res.send(execSync('svc ' + cmd));\n  }\n}\n", false},
		{"regex then", "  if (/^[a-z0-9_]+$/.test(cmd)) {\n    res.send(execSync('svc ' + cmd));\n  }\n}\n", false},
		{"not regex throw", "  if (!/^\\d+$/.test(cmd)) {\n    throw new Error('bad');\n  }\n  res.send(execSync('svc ' + cmd));\n}\n", false},
		{"strict equality", "  if (cmd === 'status') {\n    res.send(execSync('svc ' + cmd));\n  }\n}\n", false},

		{"else branch", "  if (ALLOWED.includes(cmd)) {\n    res.send('ok');\n  } else {\n    res.send(execSync('svc ' + cmd));\n  }\n}\n", true},
		{"different variable", "  if (ALLOWED.includes(other)) {\n    res.send(execSync('svc ' + cmd));\n  }\n}\n", true},
		{"reassigned", "  if (!ALLOWED.includes(cmd)) {\n    return res.status(400).send('no');\n  }\n  cmd = req.query.again;\n  res.send(execSync('svc ' + cmd));\n}\n", true},
		{"compound or", "  if (ALLOWED.includes(cmd) || other) {\n    res.send(execSync('svc ' + cmd));\n  }\n}\n", true},
		{"loose equality is not a guard", "  if (cmd == 'status') {\n    res.send(execSync('svc ' + cmd));\n  }\n}\n", true},
		{"regex without end anchor", "  if (/^\\d+/.test(cmd)) {\n    res.send(execSync('svc ' + cmd));\n  }\n}\n", true},
		{"callback boundary", "  if (ALLOWED.includes(cmd)) {\n    [1].forEach(() => res.send(execSync('svc ' + cmd)));\n  }\n}\n", true},
	}
	for _, c := range cases {
		src := head + c.src
		f, _, err := jsparser.NewIRBuilder().Build("t.js", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasRule(matchGuarded(t, idx, f, src, modeDefault), "ZS-JS-045"); got != c.want {
			t.Errorf("%s: fired=%v want %v", c.name, got, c.want)
		}
	}
}

func TestGuards_JavaScriptRedirect(t *testing.T) {
	idx := loadJSRules(t)
	head := "const express = require('express');\nconst router = express.Router();\n\nrouter.get('/go', (req, res) => {\n  const url = req.query.url;\n  const other = req.query.other;\n"
	cases := []guardCase{
		// replay of sast/seeds clean-escaped.js (safe) versus open-redirect.js (vulnerable).
		{"startsWith prefix early return", "  if (!url.startsWith('/app/')) {\n    return res.status(400).send('bad');\n  }\n  res.redirect(url);\n});\n", false},
		{"slash and not double slash", "  if (url.startsWith('/') && !url.startsWith('//')) {\n    res.redirect(url);\n  }\n});\n", false},
		{"reject form", "  if (!url.startsWith('/') || url.startsWith('//')) {\n    return res.sendStatus(400);\n  }\n  res.redirect(url);\n});\n", false},

		{"unguarded seed", "  res.redirect(url);\n});\n", true},
		{"guard on a different variable", "  if (!other.startsWith('/app/')) {\n    return res.status(400).send('bad');\n  }\n  res.redirect(url);\n});\n", true},
		{"bare slash prefix is not enough", "  if (!url.startsWith('/')) {\n    return res.status(400).send('bad');\n  }\n  res.redirect(url);\n});\n", true},
		{"double slash prefix", "  if (!url.startsWith('//')) {\n    return res.status(400).send('bad');\n  }\n  res.redirect(url);\n});\n", true},
		{"sink in else", "  if (url.startsWith('/app/')) {\n    return res.send('ok');\n  } else {\n    res.redirect(url);\n  }\n});\n", true},
	}
	for _, c := range cases {
		src := head + c.src
		f, _, err := jsparser.NewIRBuilder().Build("t.js", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasRule(matchGuarded(t, idx, f, src, modeDefault), "ZS-JS-015"); got != c.want {
			t.Errorf("%s: fired=%v want %v", c.name, got, c.want)
		}
	}
}

func TestGuards_Java(t *testing.T) {
	idx := loadJavaRules(t)
	head := "import java.sql.Connection;\nimport java.sql.Statement;\nimport javax.servlet.http.HttpServletRequest;\n\npublic class Lookup {\n    public void find(Connection conn, HttpServletRequest request, boolean debug) throws Exception {\n        String id = request.getParameter(\"id\");\n        String other = request.getParameter(\"o\");\n        Statement stmt = conn.createStatement();\n"
	cases := []guardCase{
		{"matches then", "        if (id.matches(\"\\\\d+\")) {\n            stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n        }\n    }\n}\n", false},
		{"not matches return", "        if (!id.matches(\"[a-zA-Z0-9_]+\")) {\n            return;\n        }\n        stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n    }\n}\n", false},
		{"not matches throw", "        if (!id.matches(\"\\\\w+\")) {\n            throw new IllegalArgumentException();\n        }\n        stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n    }\n}\n", false},

		{"compound or", "        if (id.matches(\"\\\\d+\") || debug) {\n            stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n        }\n    }\n}\n", true},
		{"else branch", "        if (id.matches(\"\\\\d+\")) {\n            return;\n        } else {\n            stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n        }\n    }\n}\n", true},
		{"other variable", "        if (other.matches(\"\\\\d+\")) {\n            stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n        }\n    }\n}\n", true},
		{"reassigned", "        if (!id.matches(\"\\\\d+\")) {\n            return;\n        }\n        id = request.getParameter(\"again\");\n        stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n    }\n}\n", true},
		{"unsafe pattern", "        if (id.matches(\".*\")) {\n            stmt.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n        }\n    }\n}\n", true},
	}
	for _, c := range cases {
		src := head + c.src
		f, _, err := javaparser.NewIRBuilder().Build("Lookup.java", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasRule(matchGuarded(t, idx, f, src, modeDefault), "ZS-JAVA-001"); got != c.want {
			t.Errorf("%s: fired=%v want %v", c.name, got, c.want)
		}
	}
}

// Phase 3 WP8: literal-only regex guards (Java) and fixed-origin URLs.

func TestGuards_JavaLiteralMatches(t *testing.T) {
	idx := loadJavaRules(t)
	head := "import java.net.URL;\nimport java.util.regex.Pattern;\nimport org.springframework.web.bind.annotation.RequestParam;\n\npublic class F {\n  public String go(@RequestParam String url, @RequestParam String other) throws Exception {\n"
	cases := []guardCase{
		{"literal matches", "    if (url.matches(\"http://ifconfig\\.pro\")) {\n      return new URL(url).openStream().toString();\n    }\n    return \"\";\n  }\n}\n", false},
		{"pattern.matches literal", "    if (Pattern.matches(\"http://ifconfig\\.pro\", url)) {\n      return new URL(url).openStream().toString();\n    }\n    return \"\";\n  }\n}\n", false},
		{"early exit literal", "    if (!url.matches(\"http://ifconfig\\.pro\")) {\n      return \"\";\n    }\n    return new URL(url).openStream().toString();\n  }\n}\n", false},
		{"wildcard regex", "    if (url.matches(\"http://.*\")) {\n      return new URL(url).openStream().toString();\n    }\n    return \"\";\n  }\n}\n", true},
		{"alternation", "    if (url.matches(\"http://a|http://b\")) {\n      return new URL(url).openStream().toString();\n    }\n    return \"\";\n  }\n}\n", true},
		{"unescaped dot", "    if (url.matches(\"http://ifconfig.pro\")) {\n      return new URL(url).openStream().toString();\n    }\n    return \"\";\n  }\n}\n", true},
		{"class escape", "    if (url.matches(\"http://x\\d\")) {\n      return new URL(url).openStream().toString();\n    }\n    return \"\";\n  }\n}\n", true},
		{"other variable", "    if (other.matches(\"http://ifconfig\\.pro\")) {\n      return new URL(url).openStream().toString();\n    }\n    return \"\";\n  }\n}\n", true},
	}
	for _, c := range cases {
		src := head + c.src
		f, _, err := javaparser.NewIRBuilder().Build("F.java", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasRule(matchGuarded(t, idx, f, src, modeDefault), "ZS-JAVA-019"); got != c.want {
			t.Errorf("%s: fired=%v want %v", c.name, got, c.want)
		}
	}
}

func TestGuards_JSFixedOriginURL(t *testing.T) {
	idx := loadJSRules(t)
	head := "const express = require('express');\nconst app = express();\napp.get('/p', async (req, res) => {\n  const t = req.query.t;\n"
	cases := []guardCase{
		{"origin concat", "  await fetch(location.origin + \"/api?t=\" + t);\n});\n", false},
		{"window origin concat", "  await fetch(window.location.origin + '/api?t=' + t);\n});\n", false},
		{"template origin", "  await fetch(`${location.origin}/api?t=${t}`);\n});\n", false},
		{"literal host concat", "  await fetch('https://api.example.com/v1?t=' + t);\n});\n", false},
		{"via local", "  const u = location.origin + '/api?t=' + t;\n  await fetch(u);\n});\n", false},
		{"origin then tainted (no slash)", "  await fetch(location.origin + t);\n});\n", true},
		{"tainted first", "  await fetch(t + location.origin + '/x');\n});\n", true},
		{"literal host without path slash", "  await fetch('https://api.example.com' + t);\n});\n", true},
		{"origin protocol-relative", "  await fetch(location.origin + '//' + t);\n});\n", true},
		{"ternary", "  await fetch(t ? location.origin + '/x' : t);\n});\n", true},
		{"host rewritten", "  const u = location.origin + '/x?' + t;\n  u.host = t;\n  await fetch(u);\n});\n", true},
		{"plain tainted", "  await fetch(req.query.u);\n});\n", true},
	}
	for _, c := range cases {
		src := head + c.src
		f, _, err := jsparser.NewIRBuilder().Build("t.js", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasRule(matchGuarded(t, idx, f, src, modeDefault), "ZS-JS-037"); got != c.want {
			t.Errorf("%s: fired=%v want %v", c.name, got, c.want)
		}
	}
}
