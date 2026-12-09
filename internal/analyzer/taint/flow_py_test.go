//go:build cgo

package taint_test

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
)

const flowPyHead = "import shlex\nfrom flask import request\n"

func TestFlowPython(t *testing.T) {
	runFlowCases(t, core.LangPython, []flowCase{
		// Provable: order decides.
		{name: "kill-reassign", src: flowPyHead + "def f():\n    x = request.args.get('q')\n    x = 'a'\n    run(x)  # USE\n", use: "x", wantOK: true, want: taint.FlowClean},
		{name: "clean-then-later-taint", src: flowPyHead + "def f():\n    x = 'a'\n    run(x)  # USE\n    x = request.args.get('q')\n    log(x)\n", use: "x", wantOK: true, want: taint.FlowClean},
		{name: "concat-literals", src: flowPyHead + "def f():\n    x = 'a' + 'b'\n    run(x)  # USE\n    x = request.args.get('q')\n", use: "x", wantOK: true, want: taint.FlowClean},
		{name: "sanitize-then-use", src: flowPyHead + "def f():\n    x = request.args.get('q')\n    x = shlex.quote(x)\n    run(x)  # USE\n    x = request.args.get('r')\n", use: "x", wantOK: true, want: taint.FlowSanitized, kinds: true},
		{name: "clean-plus-arm-sanitized", src: flowPyHead + "def f(n, c):\n    x = 'ls'\n    if c:\n        x = shlex.quote(n)\n    run(x)  # USE\n    x = request.args.get('r')\n", use: "x", wantOK: true, want: taint.FlowSanitized, kinds: true},
		{name: "clean-plus-arm-clean", src: flowPyHead + "def f(c):\n    x = 'ls'\n    if c:\n        x = 'dir'\n    run(x)  # USE\n    x = request.args.get('r')\n", use: "x", wantOK: true, want: taint.FlowClean},
		{name: "tainted-then-sanitize-after-use", src: flowPyHead + "def f():\n    x = request.args.get('q')\n    run(x)  # USE\n    x = shlex.quote(x)\n", use: "x", wantOK: true, want: taint.FlowTainted},
		{name: "tainted-one-arm-sanitized", src: flowPyHead + "def f(c):\n    x = request.args.get('q')\n    if c:\n        x = shlex.quote(x)\n    run(x)  # USE\n", use: "x", wantOK: true, want: taint.FlowTainted},
		{name: "tainted-for-body-clean", src: flowPyHead + "def f(items):\n    x = request.args.get('q')\n    for i in items:\n        x = 'a'\n    run(x)  # USE\n", use: "x", wantOK: true, want: taint.FlowTainted},
		{name: "arm-tainted-after-clean", src: flowPyHead + "def f(c):\n    x = 'a'\n    if c:\n        x = request.args.get('q')\n    run(x)  # USE\n", use: "x", wantOK: true, want: taint.FlowTainted},
		{name: "with-body-def-dominates", src: flowPyHead + "def f(p):\n    with open(p) as fh:\n        x = 'a'\n    run(x)  # USE\n    x = request.args.get('q')\n", use: "x", wantOK: true, want: taint.FlowClean},

		// Conservative: every one of these must give no claim.
		{name: "both-arms-overwrite-tainted", src: flowPyHead + "def f(c):\n    x = request.args.get('q')\n    if c:\n        x = 'a'\n    else:\n        x = 'b'\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "elif-chain-overwrite-tainted", src: flowPyHead + "def f(c, d):\n    x = request.args.get('q')\n    if c:\n        x = 'a'\n    elif d:\n        x = 'b'\n    else:\n        x = 'c'\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "try-body-overwrite-tainted", src: flowPyHead + "def f():\n    x = request.args.get('q')\n    try:\n        x = 'a'\n    except Exception:\n        x = 'b'\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "while-body-overwrite-tainted", src: flowPyHead + "def f(c):\n    x = request.args.get('q')\n    while c:\n        x = 'a'\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "loop-later-taint-reaches", src: flowPyHead + "def f(items):\n    x = 'a'\n    for i in items:\n        run(x)  # USE\n        x = request.args.get('q')\n", use: "x", wantOK: false},
		{name: "use-in-nested-function", src: flowPyHead + "def f():\n    x = 'a'\n    def g():\n        run(x)  # USE\n    g()\n", use: "x", wantOK: false},
		{name: "nested-nonlocal-assign", src: flowPyHead + "def f():\n    x = 'a'\n    def g():\n        nonlocal x\n        x = request.args.get('q')\n    g()\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "global-decl", src: flowPyHead + "def f():\n    global x\n    x = 'a'\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "for-rebind", src: flowPyHead + "def f(items):\n    x = 'a'\n    for x in items:\n        pass\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "with-as-rebind", src: flowPyHead + "def f(p):\n    x = 'a'\n    with open(p) as x:\n        pass\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "except-as-rebind", src: flowPyHead + "def f():\n    x = 'a'\n    try:\n        pass\n    except Exception as x:\n        pass\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "comprehension-target", src: flowPyHead + "def f(items):\n    x = 'a'\n    return [run(x) for x in items]  # USE\n", use: "x", wantOK: false},
		{name: "walrus-rebind", src: flowPyHead + "def f():\n    x = 'a'\n    if (x := request.args.get('q')):\n        pass\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "augmented", src: flowPyHead + "def f():\n    x = 'a'\n    x += request.args.get('q')\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "tuple-destructure", src: flowPyHead + "def f():\n    x = 'a'\n    x, y = request.args.get('q'), 1\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "param-no-def", src: flowPyHead + "def f(x):\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "param-one-arm-clean", src: flowPyHead + "def f(x, c):\n    if c:\n        x = 'a'\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "list-literal-not-clean", src: flowPyHead + "def f(t):\n    x = []\n    x.append(t)\n    run(x)  # USE\n    x = request.args.get('q')\n", use: "x", wantOK: false},
		{name: "fstring-not-clean", src: flowPyHead + "def f(t):\n    x = f'a{t}'\n    run(x)  # USE\n    x = request.args.get('q')\n", use: "x", wantOK: false},
		{name: "call-not-clean", src: flowPyHead + "def f(t):\n    x = make(t)\n    run(x)  # USE\n    x = request.args.get('q')\n", use: "x", wantOK: false},
		{name: "wrapped-sanitizer-not-whole-rhs", src: flowPyHead + "def f():\n    x = request.args.get('q')\n    x = wrap(shlex.quote(x))\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "del", src: flowPyHead + "def f():\n    x = 'a'\n    del x\n    x = request.args.get('q')\n    run(x)  # USE\n", use: "x", wantOK: false},
		{name: "module-level-use", src: flowPyHead + "x = 'a'\nrun(x)  # USE\n", use: "x", wantOK: false},
		{name: "attribute-target-is-no-def", src: flowPyHead + "def f(o):\n    x = 'a'\n    o.x = request.args.get('q')\n    run(x)  # USE\n", use: "x", wantOK: true, want: taint.FlowClean},
	})
}

// TestFlowPythonNameKeyedJoinIsPerFunction: the same name in two functions
// gets two answers.
func TestFlowPythonNameKeyedJoinIsPerFunction(t *testing.T) {
	src := flowPyHead + "def a():\n    name = 'a'\n    run(name)\n\ndef b():\n    name = request.args.get('q')\n    run(name)  # USE\n"
	f := parseFlow(t, core.LangPython, src)
	res := taint.BuildContextWithOptions(f, symboltable.NewBuilder().Build(f), nil, taint.Options{})
	ff, ok := res.Flow.At(findUse(t, f, src, "name"), "name")
	if !ok || ff.State != taint.FlowTainted {
		t.Fatalf("b(): %+v ok=%v", ff, ok)
	}
}

// TestNameMapIgnoresValuelessDeclarationsAndClassFields is the dvpwa shape: a
// class-body field must not clean a same-named parameter of a method.
func TestNameMapIgnoresValuelessDeclarationsAndClassFields(t *testing.T) {
	cases := map[string]string{
		"annotation-only": "from typing import NamedTuple\nclass C(NamedTuple):\n    title: str\n    @staticmethod\n    def add(conn, title):\n        pass\n",
		"class-literal":   "class C:\n    title = 'x'\n    def add(self, conn, title):\n        pass\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			f := parseFlow(t, core.LangPython, src)
			res := taint.BuildContextWithOptions(f, symboltable.NewBuilder().Build(f), nil, taint.Options{})
			if !res.Tainted["title"] {
				t.Fatal("the class field cleaned the same-named parameter")
			}
		})
	}
	// A class attribute that is itself a source still taints.
	f := parseFlow(t, core.LangPython, "from flask import request\nclass C:\n    q = request.args.get('q')\n")
	if !taint.BuildContextWithOptions(f, symboltable.NewBuilder().Build(f), nil, taint.Options{}).Tainted["q"] {
		t.Fatal("tainted class attribute lost")
	}
}
