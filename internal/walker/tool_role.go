package walker

import (
	"regexp"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// toolDirSegments are directory names where command-line tools, helper
// scripts and examples commonly live. A hint only: "utils" is also where real
// library helpers live in web applications, so a directory alone never
// demotes a file; ContentLooksLikeTool requires a second, content signal.
var toolDirSegments = map[string]bool{
	"utils": true, "scripts": true, "tools": true, "bin": true,
	"cli": true, "examples": true, "hack": true, "devtools": true,
}

// HasToolDirSegment reports whether a directory component of relPath (the
// file name itself excluded) is a tool-ish directory name.
func HasToolDirSegment(relPath string) bool {
	parts := strings.Split(strings.ReplaceAll(relPath, "\\", "/"), "/")
	for _, p := range parts[:max(len(parts)-1, 0)] {
		if toolDirSegments[strings.ToLower(p)] {
			return true
		}
	}
	return false
}

var (
	toolShebang   = regexp.MustCompile(`\A#![^\n]*`)
	pyCLIUse      = regexp.MustCompile(`(?m)\b(?:argparse|click|typer|optparse)\b|\bsys\.argv\b`)
	pyMainGuard   = regexp.MustCompile(`(?m)^if[ \t]+__name__[ \t]*==[ \t]*['"]__main__['"]`)
	jsProcessArgv = regexp.MustCompile(`\bprocess\.argv\b`)

	// An inbound request source or a web framework: either makes the file a
	// request handler, never a tool. Deliberately broader than the taint
	// sources so that doubt keeps the file in the default tier.
	pyWebEvidence = regexp.MustCompile(`(?m)\brequest\.(?:args|form|values|json|data|files|cookies|headers|GET|POST|REQUEST|get_json|query|match_info|rel_url)\b|^[ \t]*(?:from|import)[ \t]+(?:flask|django|fastapi|aiohttp|bottle|pyramid|tornado|sanic|starlette|falcon|cherrypy|web2py|quart)\b|@\w+\.(?:route|get|post|put|delete|patch)\(|\bself\.request\b`)
	jsWebEvidence = regexp.MustCompile(`\b(?:req|request|ctx)\.(?:body|query|params|headers|cookies)\b|['"](?:express|koa|fastify|@hapi/hapi|hapi|restify|next|next/server|@nestjs/common)['"]|\bhttp\.createServer\b|\bhttps\.createServer\b`)
)

// ContentLooksLikeTool reports whether a Python or JavaScript/TypeScript file
// is a command-line tool or dev script rather than a request handler: no
// high-confidence web framework (frameworks), no inbound request source, and
// at least two of: shebang line, tool-ish directory (inToolDir, see
// HasToolDirSegment), CLI argument parsing, a __main__ guard (Python) or
// process.argv use (JS). The directory alone is never enough.
func ContentLooksLikeTool(lang core.Language, src []byte, frameworks []string, inToolDir bool) bool {
	if len(frameworks) > 0 {
		return false
	}
	if len(src) > contentRoleWindow {
		src = src[:contentRoleWindow]
	}
	signals := 0
	if inToolDir {
		signals++
	}
	if toolShebang.Match(src) {
		signals++
	}
	switch lang {
	case core.LangPython:
		if pyWebEvidence.Match(src) {
			return false
		}
		if pyCLIUse.Match(src) {
			signals++
		}
		if pyMainGuard.Match(src) {
			signals++
		}
	case core.LangJavaScript, core.LangTypeScript:
		if jsWebEvidence.Match(src) {
			return false
		}
		if jsProcessArgv.Match(src) {
			signals++
		}
	default:
		return false
	}
	return signals >= 2
}
