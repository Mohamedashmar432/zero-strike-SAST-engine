package walker

import (
	"regexp"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// contentRoleWindow is how much of a file ContentLooksLikeTest reads.
const contentRoleWindow = 64 * 1024

var (
	pyTestImport = regexp.MustCompile(`(?m)^[ \t]*(?:import|from)[ \t]+(?:pytest|unittest)\b`)
	pyTestMarker = regexp.MustCompile(`(?m)^[ \t]*(?:def[ \t]+test_\w*[ \t]*\(|class[ \t]+\w+[ \t]*\([^)\n]*TestCase[^)\n]*\))`)

	jsTestImport = regexp.MustCompile(`(?m)(?:\b(?:import|require)\b[^\n]*['"](?:jest|vitest|mocha|chai|@testing-library/[\w-]+|@jest/globals)['"]|\bfrom[ \t]+['"](?:jest|vitest|mocha|chai|@testing-library/[\w-]+|@jest/globals)['"])`)
	jsDescribe   = regexp.MustCompile(`(?m)^[ \t]*describe[ \t]*\(`)
	jsItTest     = regexp.MustCompile(`(?m)^[ \t]*(?:it|test)[ \t]*\(`)
	jsExpect     = regexp.MustCompile(`(?m)^[ \t]*expect[ \t]*\(`)

	javaTestImport = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+(?:static[ \t]+)?org\.(?:junit|testng)\b`)
	javaTestMarker = regexp.MustCompile(`(?m)^[ \t]*@Test\b`)

	csTestImport = regexp.MustCompile(`(?m)^[ \t]*using[ \t]+(?:Xunit|NUnit\.Framework|Microsoft\.VisualStudio\.TestTools\.UnitTesting|MSTest)\b`)
	csTestMarker = regexp.MustCompile(`(?m)^[ \t]*\[(?:Fact|Test|TestMethod)(?:[ \t]*\([^\]\n]*\))?\]`)

	goTestImport = regexp.MustCompile(`(?m)^[ \t]*(?:import[ \t]+)?"testing"`)
	goTestMarker = regexp.MustCompile(`(?m)^func[ \t]+Test\w+\([ \t]*\w+[ \t]+\*testing\.T[ \t]*\)`)

	phpTestImport = regexp.MustCompile(`PHPUnit`)
	phpTestMarker = regexp.MustCompile(`(?m)\bextends[ \t]+(?:[\w\\]*)TestCase\b`)
)

// ContentLooksLikeTest reports whether the first 64 KiB of src is unit-test
// code: a test-framework import AND a test marker. Either alone is not enough
// (a Flask app may mention "test", a module may use unittest.mock). It
// complements the path-based ClassifyRole for test files in production paths.
// HTML is never a test.
func ContentLooksLikeTest(lang core.Language, src []byte) bool {
	if len(src) > contentRoleWindow {
		src = src[:contentRoleWindow]
	}
	switch lang {
	case core.LangPython:
		return pyTestImport.Match(src) && pyTestMarker.Match(src)
	case core.LangJavaScript, core.LangTypeScript:
		if !jsTestImport.Match(src) {
			return false
		}
		n := 0
		for _, re := range []*regexp.Regexp{jsDescribe, jsItTest, jsExpect} {
			if re.Match(src) {
				n++
			}
		}
		return n >= 2
	case core.LangJava:
		return javaTestImport.Match(src) && javaTestMarker.Match(src)
	case core.LangCSharp:
		return csTestImport.Match(src) && csTestMarker.Match(src)
	case core.LangGo:
		return goTestImport.Match(src) && goTestMarker.Match(src)
	case core.LangPHP:
		return phpTestImport.Match(src) && phpTestMarker.Match(src)
	}
	return false
}
