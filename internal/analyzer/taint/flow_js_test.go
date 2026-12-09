//go:build cgo

package taint_test

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

const flowJSHead = "const { exec } = require('child_process');\n"

func TestFlowJavaScript(t *testing.T) {
	runFlowCases(t, core.LangJavaScript, []flowCase{
		{name: "kill-reassign", src: flowJSHead + "function f(req) {\n  let h = req.query.h;\n  h = 'a';\n  exec(h); // USE\n}\n", use: "h", wantOK: true, want: taint.FlowClean},
		{name: "clean-then-later-taint", src: flowJSHead + "function f(req) {\n  let h = 'a';\n  exec(h); // USE\n  h = req.query.h;\n  log(h);\n}\n", use: "h", wantOK: true, want: taint.FlowClean},
		{name: "sanitize-then-use", src: flowJSHead + "function f(req) {\n  let h = req.query.h;\n  h = shellQuote(h);\n  exec(h); // USE\n  h = req.query.o;\n}\n", use: "h", wantOK: true, want: taint.FlowSanitized, kinds: true},
		{name: "use-then-sanitize", src: flowJSHead + "function f(req) {\n  let h = req.query.h;\n  exec(h); // USE\n  h = shellQuote(h);\n}\n", use: "h", wantOK: true, want: taint.FlowTainted},
		{name: "one-arm-sanitized", src: flowJSHead + "function f(req, c) {\n  let h = req.query.h;\n  if (c) {\n    h = shellQuote(h);\n  }\n  exec(h); // USE\n}\n", use: "h", wantOK: true, want: taint.FlowTainted},
		{name: "clean-plus-arm-sanitized", src: flowJSHead + "function f(req, c) {\n  let h = 'a';\n  if (c) {\n    h = shellQuote(req.query.h);\n  }\n  exec(h); // USE\n  h = req.query.o;\n}\n", use: "h", wantOK: true, want: taint.FlowSanitized, kinds: true},

		{name: "if-else-overwrite", src: flowJSHead + "function f(req, c) {\n  let h = req.query.h;\n  if (c) {\n    h = 'a';\n  } else {\n    h = 'b';\n  }\n  exec(h); // USE\n}\n", use: "h", wantOK: false},
		{name: "switch-overwrite", src: flowJSHead + "function f(req, k) {\n  let h = req.query.h;\n  switch (k) {\n    case 1:\n      h = 'a';\n      break;\n    default:\n      h = 'b';\n  }\n  exec(h); // USE\n}\n", use: "h", wantOK: false},
		{name: "ternary-not-clean", src: flowJSHead + "function f(req, c) {\n  let h = c ? 'a' : 'b';\n  exec(h); // USE\n  h = req.query.h;\n}\n", use: "h", wantOK: false},
		{name: "catch-param", src: flowJSHead + "function f() {\n  let h = 'a';\n  try { g(); } catch (h) { }\n  exec(h); // USE\n  h = 1;\n}\n", use: "h", wantOK: false},
		{name: "for-of-rebind", src: flowJSHead + "function f(items) {\n  let h = 'a';\n  for (const h of items) { }\n  exec(h); // USE\n}\n", use: "h", wantOK: false},
		{name: "arrow-param-shadow", src: flowJSHead + "function f(items) {\n  let h = 'a';\n  items.forEach(h => exec(h)); // USE\n}\n", use: "h", wantOK: false},
		{name: "function-param-shadow", src: flowJSHead + "function f(items) {\n  let h = 'a';\n  items.forEach(function (h) { exec(h); }); // USE\n}\n", use: "h", wantOK: false},
		{name: "closure-reads-outer", src: flowJSHead + "function f(items) {\n  let h = 'a';\n  items.forEach(function (i) { exec(h); }); // USE\n}\n", use: "h", wantOK: false},
		{name: "closure-assigns-outer", src: flowJSHead + "function f(req) {\n  let h = 'a';\n  const g = () => { h = req.query.h; };\n  g();\n  exec(h); // USE\n}\n", use: "h", wantOK: false},
		{name: "destructure", src: flowJSHead + "function f(req) {\n  let h = 'a';\n  [h] = req.query.list;\n  exec(h); // USE\n}\n", use: "h", wantOK: false},
		{name: "undeclared-global", src: flowJSHead + "function f(req) {\n  h = 'a';\n  exec(h); // USE\n  h = req.query.h;\n}\n", use: "h", wantOK: false},
		{name: "template-not-clean", src: flowJSHead + "function f(req) {\n  let h = `a${req.query.x}`;\n  exec(h); // USE\n  h = req.query.h;\n}\n", use: "h", wantOK: false},
		{name: "array-not-clean", src: flowJSHead + "function f(req) {\n  let h = [];\n  h.push(req.query.x);\n  exec(h); // USE\n  h = req.query.h;\n}\n", use: "h", wantOK: false},
		{name: "param-no-def", src: flowJSHead + "function f(h) {\n  exec(h); // USE\n}\n", use: "h", wantOK: false},
		{name: "loop-later-taint-reaches", src: flowJSHead + "function f(req, items) {\n  let h = 'a';\n  for (const i of items) {\n    exec(h); // USE\n    h = req.query.h;\n  }\n}\n", use: "h", wantOK: false},
	})
}

func TestFlowTypeScript(t *testing.T) {
	runFlowCases(t, core.LangTypeScript, []flowCase{
		{name: "kill-reassign", src: flowJSHead + "function f(req: any) {\n  let h: string = req.query.h;\n  h = 'a';\n  exec(h); // USE\n  h = req.query.o;\n}\n", use: "h", wantOK: true, want: taint.FlowClean},
		{name: "for-of-rebind", src: flowJSHead + "function f(items: string[]) {\n  let h: string = 'a';\n  for (const h of items) { }\n  exec(h); // USE\n}\n", use: "h", wantOK: false},
	})
}
