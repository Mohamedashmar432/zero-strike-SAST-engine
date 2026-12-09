package walker

import (
	"strings"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func TestContentLooksLikeTest(t *testing.T) {
	tests := []struct {
		name string
		lang core.Language
		src  string
		want bool
	}{
		{"pytest function", core.LangPython, "import pytest\n\ndef test_x():\n    assert 1\n", true},
		{"unittest TestCase", core.LangPython, "import unittest\n\nclass T(unittest.TestCase):\n    pass\n", true},
		{"jest describe+it", core.LangJavaScript, "const {x} = require('jest');\ndescribe('a', () => {\n  it('b', () => {});\n});\n", true},
		{"vitest ts", core.LangTypeScript, "import { it, expect } from 'vitest';\nit('a', () => {\n  expect(1).toBe(1);\n});\n", true},
		{"junit", core.LangJava, "import org.junit.jupiter.api.Test;\nclass A {\n  @Test\n  void t() {}\n}\n", true},
		{"xunit", core.LangCSharp, "using Xunit;\nclass A {\n    [Fact]\n    public void T() {}\n}\n", true},
		{"go testing", core.LangGo, "package a\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) {}\n", true},
		{"phpunit", core.LangPHP, "<?php\nuse PHPUnit\\Framework\\TestCase;\nclass A extends TestCase {}\n", true},

		{"flask app with word test", core.LangPython, "from flask import Flask\napp = Flask(__name__)\n# test endpoint\n@app.route('/test')\ndef run_test():\n    return 'ok'\n", false},
		{"unittest.mock only", core.LangPython, "from unittest import mock\n\ndef handler():\n    return mock.Mock()\n", false},
		{"pytest import no tests", core.LangPython, "import pytest\n\ndef helper():\n    pass\n", false},
		{"describe in string", core.LangJavaScript, "const jest = require('jest');\nconst s = \"describe( it( expect(\";\n", false},
		{"no framework import js", core.LangJavaScript, "describe('a', () => {\n  it('b', () => {});\n});\n", false},
		{"java marker without junit", core.LangJava, "class A {\n  @Test\n  void t() {}\n}\n", false},
		{"go testing import only", core.LangGo, "package a\n\nimport \"testing\"\n\nfunc Helper(t *testing.T) {}\n", false},
		{"html never", core.LangHTML, "import pytest\ndef test_x():\n", false},
		{"marker beyond window", core.LangPython, strings.Repeat("x = 1\n", 20000) + "import pytest\ndef test_x():\n    pass\n", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ContentLooksLikeTest(tc.lang, []byte(tc.src)); got != tc.want {
				t.Errorf("ContentLooksLikeTest = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestContentLooksLikeTool(t *testing.T) {
	py := core.LangPython
	js := core.LangJavaScript
	cases := []struct {
		name  string
		lang  core.Language
		src   string
		fw    []string
		inDir bool
		want  bool
	}{
		{"shebang plus tool dir", py, "#!/usr/bin/env python3\nprint(1)\n", nil, true, true},
		{"tool dir alone", py, "def helper():\n    return 1\n", nil, true, false},
		{"shebang alone", py, "#!/usr/bin/env python3\nprint(1)\n", nil, false, false},
		{"argparse plus main guard", py, "import argparse\nif __name__ == \"__main__\":\n    pass\n", nil, false, true},
		{"argv alone", py, "import sys\nx = sys.argv\n", nil, false, false},
		{"flask route in tool dir", py, "#!/usr/bin/env python3\nfrom flask import Flask\n", nil, true, false},
		{"request source disqualifies", py, "#!/usr/bin/env python3\nx = request.form['a']\n", nil, true, false},
		{"framework hit disqualifies", py, "#!/usr/bin/env python3\n", []string{"flask"}, true, false},
		{"js shebang plus argv", js, "#!/usr/bin/env node\nconst a = process.argv[2];\n", nil, false, true},
		{"js express disqualifies", js, "#!/usr/bin/env node\nconst e = require('express');\nprocess.argv\n", nil, true, false},
		{"js req.body disqualifies", js, "process.argv\nfoo(req.body.x)\n", nil, true, false},
		{"java never", core.LangJava, "#!/x\n", nil, true, false},
	}
	for _, c := range cases {
		if got := ContentLooksLikeTool(c.lang, []byte(c.src), c.fw, c.inDir); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestHasToolDirSegment(t *testing.T) {
	for p, want := range map[string]bool{
		"utils/a.py": true, "app/Scripts/a.py": true, "a/b/bin/c.js": true,
		"utils.py": false, "app/models/a.py": false, "tools": false, "cli_x/a.py": false,
		`a\examples\b.py`: true,
	} {
		if got := HasToolDirSegment(p); got != want {
			t.Errorf("%q: got %v want %v", p, got, want)
		}
	}
}
