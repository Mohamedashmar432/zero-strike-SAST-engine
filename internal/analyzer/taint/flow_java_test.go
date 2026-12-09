//go:build cgo

package taint_test

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func javaBody(body string) string {
	return "class C {\n  void f(javax.servlet.http.HttpServletRequest request, boolean c, java.util.List<String> items) throws Exception {\n" + body + "  }\n}\n"
}

func TestFlowJava(t *testing.T) {
	runFlowCases(t, core.LangJava, []flowCase{
		{name: "kill-reassign", src: javaBody("    String h = request.getParameter(\"h\");\n    h = \"a\";\n    run(h); // USE\n"), use: "h", wantOK: true, want: taint.FlowClean},
		{name: "clean-then-later-taint", src: javaBody("    String h = \"a\";\n    run(h); // USE\n    h = request.getParameter(\"h\");\n    log(h);\n"), use: "h", wantOK: true, want: taint.FlowClean},
		{name: "cast-sanitizes", src: javaBody("    int n = Integer.parseInt(request.getParameter(\"n\"));\n    run(n); // USE\n    n = 3;\n"), use: "n", wantOK: true, want: taint.FlowSanitized, kinds: true},
		{name: "sanitize-then-use", src: javaBody("    String h = request.getParameter(\"h\");\n    h = ESAPI.encoder().encodeForSQL(null, h);\n    run(h); // USE\n    h = request.getParameter(\"o\");\n"), use: "h", wantOK: true, want: taint.FlowSanitized, kinds: true},
		{name: "use-then-sanitize", src: javaBody("    String h = request.getParameter(\"h\");\n    run(h); // USE\n    h = ESAPI.encoder().encodeForSQL(null, h);\n"), use: "h", wantOK: true, want: taint.FlowTainted},
		{name: "one-arm-sanitized", src: javaBody("    String h = request.getParameter(\"h\");\n    if (c) {\n      h = ESAPI.encoder().encodeForSQL(null, h);\n    }\n    run(h); // USE\n"), use: "h", wantOK: true, want: taint.FlowTainted},
		{name: "declaration-only-is-no-def", src: javaBody("    String h = \"a\";\n    String g;\n    run(h); // USE\n    h = request.getParameter(\"h\");\n"), use: "h", wantOK: true, want: taint.FlowClean},

		{name: "if-else-overwrite", src: javaBody("    String h = request.getParameter(\"h\");\n    if (c) {\n      h = \"a\";\n    } else {\n      h = \"b\";\n    }\n    run(h); // USE\n"), use: "h", wantOK: false},
		{name: "switch-overwrite", src: javaBody("    String h = request.getParameter(\"h\");\n    switch (items.size()) {\n      case 1:\n        h = \"a\";\n        break;\n      default:\n        h = \"b\";\n    }\n    run(h); // USE\n"), use: "h", wantOK: false},
		{name: "foreach-rebind", src: javaBody("    String h = \"a\";\n    for (String x : items) { h = x; }\n    run(h); // USE\n    h = request.getParameter(\"h\");\n"), use: "h", wantOK: false},
		{name: "foreach-var-name", src: javaBody("    String h = \"a\";\n    for (String h2 : items) { }\n    run(h); // USE\n    h = request.getParameter(\"h\");\n"), use: "h", wantOK: true, want: taint.FlowClean},
		{name: "catch-param", src: javaBody("    String h = \"a\";\n    try { g(); } catch (Exception h) { }\n    run(h); // USE\n"), use: "h", wantOK: false},
		{name: "instanceof-pattern", src: javaBody("    Object o = request;\n    String h = \"a\";\n    if (o instanceof String h2) { }\n    run(h); // USE\n    h = request.getParameter(\"h\");\n"), use: "h", wantOK: true, want: taint.FlowClean},
		{name: "lambda-use", src: javaBody("    String h = \"a\";\n    items.forEach(i -> run(h)); // USE\n"), use: "h", wantOK: false},
		{name: "undeclared-field-assign", src: javaBody("    field = \"a\";\n    run(field); // USE\n    field = request.getParameter(\"h\");\n"), use: "field", wantOK: false},
		{name: "ternary-not-clean", src: javaBody("    String h = c ? \"a\" : \"b\";\n    run(h); // USE\n    h = request.getParameter(\"h\");\n"), use: "h", wantOK: false},
		{name: "param-no-def", src: "class C {\n  void f(String h) {\n    run(h); // USE\n  }\n}\n", use: "h", wantOK: false},
		{name: "loop-later-taint-reaches", src: javaBody("    String h = \"a\";\n    for (String i : items) {\n      run(h); // USE\n      h = request.getParameter(\"h\");\n    }\n"), use: "h", wantOK: false},
		{name: "try-overwrite", src: javaBody("    String h = request.getParameter(\"h\");\n    try {\n      h = \"a\";\n    } catch (Exception e) {\n      h = \"b\";\n    }\n    run(h); // USE\n"), use: "h", wantOK: false},
	})
}
