//go:build cgo

package engine_test

import "testing"

// Phase 2 WP3: proof-gated sink rules. Each fires on a real source reaching the
// sink and stays silent when the only taint is a weakly seeded parameter or the
// argument is constant. Helpers live in the other integration files.

func TestProofGated_PythonExecute(t *testing.T) {
	_, idx := loadPythonRules(t)
	real := "from flask import request\ndef f(cur):\n    n = request.args.get('n')\n    cur.execute(\"SELECT * FROM t WHERE n = '\" + n + \"'\")\n"
	weak := "def f(cur, n):\n    cur.execute(\"SELECT * FROM t WHERE n = '\" + n + \"'\")\n"
	if !hasRule(matchSource(t, idx, real), "ZS-PY-186") {
		t.Error("ZS-PY-186 must fire for a real source in the query")
	}
	if hasRule(matchSource(t, idx, weak), "ZS-PY-186") {
		t.Error("ZS-PY-186 must not fire on a weakly seeded parameter")
	}
}

func TestProofGated_PythonOsSystemConstant(t *testing.T) {
	_, idx := loadPythonRules(t)
	if hasRule(matchSource(t, idx, "import os\nos.system('clear')\n"), "ZS-PY-005") {
		t.Error("ZS-PY-005 must not fire on a constant command")
	}
	real := "import os\nfrom flask import request\nos.system('ping ' + request.args['h'])\n"
	if !hasRule(matchSource(t, idx, real), "ZS-PY-005") {
		t.Error("ZS-PY-005 must fire on a request-derived command")
	}
}

func TestProofGated_JSExecAndQuery(t *testing.T) {
	idx := loadJSRules(t)
	realExec := "const { exec } = require('child_process');\nfunction f(req) { const h = req.query.h; exec('ping ' + h); }\n"
	weakExec := "const { exec } = require('child_process');\nfunction f(h) { exec('ping ' + h); }\n"
	if !hasRule(matchJSSource(t, idx, realExec), "ZS-JS-191") {
		t.Error("ZS-JS-191 must fire for a real source")
	}
	if hasRule(matchJSSource(t, idx, weakExec), "ZS-JS-191") {
		t.Error("ZS-JS-191 must not fire on a weakly seeded parameter")
	}
	realQ := "function f(req, db) { const n = req.query.n; db.query(\"SELECT * FROM t WHERE n = '\" + n + \"'\"); }\n"
	weakQ := "function f(db, n) { db.query(\"SELECT * FROM t WHERE n = '\" + n + \"'\"); }\n"
	if !hasRule(matchJSSource(t, idx, realQ), "ZS-JS-192") {
		t.Error("ZS-JS-192 must fire for a real source")
	}
	if hasRule(matchJSSource(t, idx, weakQ), "ZS-JS-192") {
		t.Error("ZS-JS-192 must not fire on a weakly seeded parameter")
	}
}

func TestProofGated_TSQuery(t *testing.T) {
	idx := loadTSRules(t)
	real := "function f(req: any, db: any) { const n = req.query.n; db.query(\"SELECT * FROM t WHERE n = '\" + n + \"'\"); }\n"
	weak := "function f(db: any, n: string) { db.query(\"SELECT * FROM t WHERE n = '\" + n + \"'\"); }\n"
	if !hasRule(matchTSSource(t, idx, real), "ZS-TS-192") {
		t.Error("ZS-TS-192 must fire for a real source")
	}
	if hasRule(matchTSSource(t, idx, weak), "ZS-TS-192") {
		t.Error("ZS-TS-192 must not fire on a weakly seeded parameter")
	}
}

func TestProofGated_JavaSinks(t *testing.T) {
	idx := loadJavaRules(t)
	cases := []struct{ id, body, weak string }{
		{"ZS-JAVA-056", "Runtime.getRuntime().exec(\"ping \" + p);", "Runtime.getRuntime().exec(\"ping \" + p);"},
		{"ZS-JAVA-057", "new ProcessBuilder(\"sh\", \"-c\", p).start();", "new ProcessBuilder(\"sh\", \"-c\", p).start();"},
		{"ZS-JAVA-058", "c.createStatement().executeUpdate(\"U \" + p);", "c.createStatement().executeUpdate(\"U \" + p);"},
		{"ZS-JAVA-059", "jdbcTemplate.queryForList(\"S \" + p);", "jdbcTemplate.queryForList(\"S \" + p);"},
		{"ZS-JAVA-060", "response.getWriter().println(\"<p>\" + p);", "response.getWriter().println(\"<p>\" + p);"},
	}
	for _, c := range cases {
		real := "class A { void f(HttpServletRequest request, HttpServletResponse response, java.sql.Connection c) throws Exception {\n" +
			"String p = request.getParameter(\"p\");\n" + c.body + "\n} }\n"
		weak := "class A { void f(String p, HttpServletResponse response, java.sql.Connection c) throws Exception {\n" + c.weak + "\n} }\n"
		if !hasRule(matchJavaSource(t, idx, real), c.id) {
			t.Errorf("%s must fire for a real source", c.id)
		}
		if hasRule(matchJavaSource(t, idx, weak), c.id) {
			t.Errorf("%s must not fire on a weakly seeded parameter", c.id)
		}
	}
}
