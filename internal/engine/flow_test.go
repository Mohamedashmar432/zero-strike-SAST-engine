//go:build cgo

package engine_test

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/engine"
)

// WP5 engine integration: the flow overlay changes verdicts only where the
// order of definitions inside one function proves it, in both directions.

const flowPyHead = "import subprocess, shlex, html\nfrom flask import request\n\ndef run():\n"

func TestFlow_PythonOrder(t *testing.T) {
	_, idx := loadPythonRules(t)
	cases := []struct {
		name, body string
		want       bool
	}{
		// A later tainted write used to taint the earlier, clean use.
		{"clean before later taint", "    x = 'ls'\n    out = subprocess.check_output(x, shell=True)\n    x = request.args.get('x', '')\n    return out + x.encode()\n", false},
		{"sanitized before later taint", "    x = request.args.get('x', '')\n    x = shlex.quote(x)\n    out = subprocess.check_output('ls ' + x, shell=True)\n    x = request.args.get('y', '')\n    return out + x.encode()\n", false},
		{"wrong-kind sanitizer before later taint", "    x = request.args.get('x', '')\n    x = html.escape(x)\n    out = subprocess.check_output('ls ' + x, shell=True)\n    x = request.args.get('y', '')\n    return out + x.encode()\n", true},
		// A later sanitizer used to hide the earlier, tainted use.
		{"use then sanitize", "    x = request.args.get('x', '')\n    out = subprocess.check_output('ls ' + x, shell=True)\n    x = shlex.quote(x)\n    return out + x.encode()\n", true},
		{"sanitized in one arm only", "    x = request.args.get('x', '')\n    if request.args.get('q'):\n        x = shlex.quote(x)\n    return subprocess.check_output('ls ' + x, shell=True)\n", true},
		// Both arms overwrite: the engine makes no claim, the name map stands (clean).
		{"both arms clean", "    x = request.args.get('x', '')\n    if request.args.get('q'):\n        x = 'a'\n    else:\n        x = 'b'\n    return subprocess.check_output('ls ' + x, shell=True)\n", false},
		{"plain taint", "    x = request.args.get('x', '')\n    return subprocess.check_output('ls ' + x, shell=True)\n", true},
	}
	for _, c := range cases {
		got := hasRule(matchPy(t, idx, flowPyHead+c.body, false), "ZS-PY-031")
		if got != c.want {
			t.Errorf("%s: fired=%v want %v", c.name, got, c.want)
		}
	}
}

// TestFlow_LegacyIgnoresOverlay: precision legacy keeps the name map verdicts.
func TestFlow_LegacyIgnoresOverlay(t *testing.T) {
	_, idx := loadPythonRules(t)
	src := flowPyHead + "    x = 'ls'\n    out = subprocess.check_output(x, shell=True)\n    x = request.args.get('x', '')\n    return out + x.encode()\n"
	if !hasRule(matchPy(t, idx, src, true), "ZS-PY-031") {
		t.Error("legacy mode must keep the flow-insensitive verdict")
	}
}

func summarize(rs []engine.MatchResult) []string {
	var out []string
	for _, r := range rs {
		out = append(out, fmt.Sprintf("%s %v %s", r.Rule.ID, r.Node.Location, r.TaintedVar))
	}
	return out
}

// TestNilFlowIsByteIdentical: with no overlay (Flow nil, as for Go, PHP, C#
// and legacy mode) the matcher's output is the same as before the overlay
// existed. A flow-neutral program must give identical results either way.
func TestNilFlowIsByteIdentical(t *testing.T) {
	_, idx := loadPythonRules(t)
	src := flowPyHead + "    x = request.args.get('x', '')\n    return subprocess.check_output('ls ' + x, shell=True)\n"
	a := summarize(matchPy(t, idx, src, false))
	b := summarize(matchPy(t, idx, src, true))
	if len(a) == 0 || !reflect.DeepEqual(a, b) {
		t.Errorf("flow-neutral program differs between default and legacy:\n%v\n%v", a, b)
	}
}
