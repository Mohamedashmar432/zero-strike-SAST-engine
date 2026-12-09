//go:build cgo

package taint_test

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	jsparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	pythonparser "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/python"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
)

func pyTaint(t *testing.T, src string, legacy bool) taint.Result {
	t.Helper()
	f, _, err := pythonparser.NewIRBuilder().Build("a.py", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return runTaint(f, legacy)
}

func jsTaint(t *testing.T, src string, legacy bool) taint.Result {
	t.Helper()
	f, _, err := jsparser.NewIRBuilder().Build("a.js", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return runTaint(f, legacy)
}

func runTaint(f *ir.IRFile, legacy bool) taint.Result {
	return taint.BuildContextWithOptions(f, symboltable.NewBuilder().Build(f), nil, taint.Options{Legacy: legacy})
}

const pyHead = "from flask import request\n"

func TestReturnsConstant_ClearsCallResult(t *testing.T) {
	src := pyHead + "K = 'ls'\ndef cmd(x):\n    return 'ls'\ndef cmd2(x):\n    if x:\n        return K\n    return\ndef run():\n    t = request.args.get('t')\n    a = cmd(t)\n    b = cmd2(t)\n"
	r := pyTaint(t, src, false)
	if r.Tainted["a"] || r.Tainted["b"] {
		t.Errorf("constant-returning helper result must be clean: a=%v b=%v", r.Tainted["a"], r.Tainted["b"])
	}
	if !r.Tainted["t"] {
		t.Error("t is a real source")
	}
	if l := pyTaint(t, src, true); !l.Tainted["a"] {
		t.Error("legacy precision keeps the old verdict (argument taint flows)")
	}
}

func TestReturnsConstant_AmbiguousDefinitionKeepsTaint(t *testing.T) {
	src := pyHead + "def cmd(x):\n    return x\ndef cmd(x):\n    return 'ls'\ndef run():\n    t = request.args.get('t')\n    a = cmd(t)\n"
	if r := pyTaint(t, src, false); !r.Tainted["a"] {
		t.Error("two definitions of cmd: any doubt means tainted")
	}
}

func TestPassThroughStillTaints(t *testing.T) {
	src := pyHead + "def cmd(x):\n    return x\ndef mixed(x):\n    if x:\n        return 'ls'\n    return x\ndef run():\n    t = request.args.get('t')\n    a = cmd(t)\n    b = mixed(t)\n"
	r := pyTaint(t, src, false)
	if !r.Tainted["a"] || !r.Tainted["b"] {
		t.Errorf("pass-through helpers must taint: a=%v b=%v", r.Tainted["a"], r.Tainted["b"])
	}
}

func TestConstTableLookup_Clean(t *testing.T) {
	src := pyHead + "CMDS = {'a': 'ls', 'b': 'df'}\ndef run():\n    k = request.args.get('k')\n    a = CMDS[k]\n    b = CMDS.get(k)\n    c = CMDS.get(k, 'uptime')\n"
	r := pyTaint(t, src, false)
	for _, v := range []string{"a", "b", "c"} {
		if r.Tainted[v] {
			t.Errorf("%s: lookup into a constant table must be clean", v)
		}
	}
	if !r.ConstTables["CMDS"] {
		t.Error("CMDS should be recorded in ConstTables")
	}
	l := pyTaint(t, src, true)
	if !l.Tainted["a"] || len(l.ConstTables) != 0 {
		t.Error("legacy precision must keep the old verdict and record no tables")
	}
	js := jsTaint(t, "const MAP = { a: 'ls', b: 'uptime' };\nfunction run(req) {\n  const k = req.query.key;\n  const v = MAP[k];\n}\n", false)
	if !js.ConstTables["MAP"] || js.Tainted["v"] {
		t.Errorf("JS object table: tables=%v v=%v", js.ConstTables, js.Tainted["v"])
	}
}

func TestMutatedTableNotConst(t *testing.T) {
	cases := map[string]string{
		"subscript write": "CMDS = {'a': 'ls'}\ndef f():\n    CMDS['b'] = request.args.get('x')\n",
		"update call":     "CMDS = {'a': 'ls'}\nCMDS.update(b=request.args.get('x'))\n",
		"reassigned":      "CMDS = {'a': 'ls'}\nCMDS = {'a': request.args.get('x')}\n",
		"non-const value": "X = request.args.get('x')\nCMDS = {'a': X}\n",
		"passed to call":  "CMDS = {'a': 'ls'}\nmutate(CMDS)\n",
		"in function":     "def f():\n    CMDS = {'a': 'ls'}\n",
		"comprehension":   "CMDS = {k: 1 for k in range(3)}\n",
		"spread":          "OTHER = {}\nCMDS = {**OTHER}\n",
	}
	for name, body := range cases {
		r := pyTaint(t, pyHead+body+"def run():\n    k = request.args.get('k')\n    a = CMDS[k]\n", false)
		if r.ConstTables["CMDS"] {
			t.Errorf("%s: must not be a constant table", name)
		}
		if !r.Tainted["a"] {
			t.Errorf("%s: lookup into a non-constant table keeps the key's taint", name)
		}
	}
	js := jsTaint(t, "const MAP = { a: 'ls' };\nMAP.b = req.query.x;\nfunction run(req) {\n  const k = req.query.key;\n  const v = MAP[k];\n}\n", false)
	if js.ConstTables["MAP"] {
		t.Error("JS property write must disqualify the table")
	}
}

func TestGetWithTaintedDefaultStaysTainted(t *testing.T) {
	src := pyHead + "CMDS = {'a': 'ls'}\ndef run():\n    k = request.args.get('k')\n    d = request.args.get('d')\n    a = CMDS.get(k, d)\n    b = CMDS.get(k, d + 'x')\n    c = CMDS[k][0]\n"
	r := pyTaint(t, src, false)
	if !r.Tainted["a"] || !r.Tainted["b"] {
		t.Errorf("tainted default flows into the result: a=%v b=%v", r.Tainted["a"], r.Tainted["b"])
	}
	if !r.Tainted["c"] {
		t.Error("only the plain NAME[key] shape is recognised")
	}
}
