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
