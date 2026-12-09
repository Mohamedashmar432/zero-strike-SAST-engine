package twin

import (
	"strings"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func fnd(rule, cwe, file string, line int) core.Finding {
	return core.Finding{RuleID: rule, CWE: []string{cwe}, Location: core.Location{File: file, StartLine: line}}
}

var (
	mk      = []Marker{{File: "a.py", Line: 3, CWE: "CWE-95"}}
	baseCas = Case{ID: "t", Rules: []string{"ZS-PY-001"}, Mechanism: "rule"}
	hit     = fnd("ZS-PY-001", "CWE-95", "a.py", 3)
)

func eval(c Case, m []Marker, v, s, mech []core.Finding) Outcome {
	return Evaluate(c, m, v, s, mech, "/v", "/s")
}

func wantReason(t *testing.T, o Outcome, sub string) {
	t.Helper()
	if o.Pass {
		t.Fatalf("expected failure containing %q, got pass", sub)
	}
	for _, r := range o.Reasons {
		if strings.Contains(r, sub) {
			return
		}
	}
	t.Fatalf("no reason contains %q: %v", sub, o.Reasons)
}

func TestHappyPath(t *testing.T) {
	o := eval(baseCas, mk, []core.Finding{hit}, nil, nil)
	if !o.Pass || o.MarkersHit != 1 || !o.MechanismProven {
		t.Fatalf("%+v", o)
	}
}

func TestA1_MarkerMissed(t *testing.T) {
	wantReason(t, eval(baseCas, mk, nil, nil, nil), "marker missed")
	// wrong line, wrong CWE do not count
	wantReason(t, eval(baseCas, mk, []core.Finding{fnd("ZS-PY-001", "CWE-95", "a.py", 4)}, nil, nil), "marker missed")
	wantReason(t, eval(baseCas, mk, []core.Finding{fnd("ZS-PY-001", "CWE-89", "a.py", 3)}, nil, nil), "marker missed")
}

func TestA1_PinnedRuleMismatch(t *testing.T) {
	m := []Marker{{File: "a.py", Line: 3, CWE: "CWE-95", RuleID: "ZS-PY-999"}}
	wantReason(t, eval(baseCas, m, []core.Finding{hit}, nil, nil), "marker missed")
	m[0].RuleID = "ZS-PY-001"
	if o := eval(baseCas, m, []core.Finding{hit}, nil, nil); !o.Pass {
		t.Fatal(o.Reasons)
	}
}

func TestA1_NoMarkers(t *testing.T) {
	wantReason(t, eval(baseCas, nil, nil, nil, nil), "no zs-expect marker")
}

func TestA2_UnmarkedVulnerableHit(t *testing.T) {
	o := eval(baseCas, mk, []core.Finding{hit, fnd("ZS-PY-001", "CWE-95", "a.py", 9)}, nil, nil)
	wantReason(t, o, "unmarked finding")
	if o.UnmarkedVulnHits != 1 {
		t.Fatal(o.UnmarkedVulnHits)
	}
	// an unrelated CWE on an unmarked line is ignored
	if o := eval(baseCas, mk, []core.Finding{hit, fnd("ZS-PY-020", "CWE-798", "a.py", 9)}, nil, nil); !o.Pass {
		t.Fatal(o.Reasons)
	}
}

func TestA3_SafeFalseAlarm(t *testing.T) {
	o := eval(baseCas, mk, []core.Finding{hit}, []core.Finding{fnd("ZS-PY-001", "CWE-95", "a.py", 3)}, nil)
	wantReason(t, o, "safe/ false alarm")
	if o.SafeHits != 1 {
		t.Fatal(o.SafeHits)
	}
	if o := eval(baseCas, mk, []core.Finding{hit}, []core.Finding{fnd("ZS-PY-020", "CWE-798", "a.py", 3)}, nil); !o.Pass {
		t.Fatal(o.Reasons)
	}
}

func TestA4_RuleMechanism(t *testing.T) {
	// rules disabled yet marker still hit -> not proven
	wantReason(t, eval(baseCas, mk, []core.Finding{hit}, nil, []core.Finding{hit}), "mechanism rule not proven")
	// requires_mechanism false skips it
	no := false
	c := baseCas
	c.RequiresMechanism = &no
	if o := eval(c, mk, []core.Finding{hit}, nil, []core.Finding{hit}); !o.Pass {
		t.Fatal(o.Reasons)
	}
}

func TestA4_OtherMechanism(t *testing.T) {
	c := baseCas
	c.Mechanism = "sanitizer:x"
	wantReason(t, eval(c, mk, []core.Finding{hit}, nil, nil), "not proven")
	if o := eval(c, mk, []core.Finding{hit}, nil, []core.Finding{fnd("ZS-PY-001", "CWE-95", "a.py", 3)}); !o.Pass {
		t.Fatal(o.Reasons)
	}
}

func TestKnownGapInversion(t *testing.T) {
	c := baseCas
	c.KnownGap = &KnownGap{Reason: "r", Ticket: "T-1"}
	// failing case passes
	if o := eval(c, mk, nil, nil, nil); !o.Pass || !strings.Contains(o.Reasons[0], "known gap") {
		t.Fatalf("%+v", o)
	}
	// passing case fails
	wantReason(t, eval(c, mk, []core.Finding{hit}, nil, nil), "known gap fixed")
}

func TestPathNormalisation(t *testing.T) {
	for _, p := range []string{`\v\a.py`, `/v/a.py`, `a.py`, `./a.py`} {
		if o := eval(baseCas, mk, []core.Finding{fnd("ZS-PY-001", "CWE-95", p, 3)}, nil, nil); o.MarkersHit != 1 {
			t.Errorf("path %q not matched: %v", p, o.Reasons)
		}
	}
	// Windows-style absolute dir with backslashes and CRLF-origin paths
	o := Evaluate(baseCas, mk, []core.Finding{fnd("ZS-PY-001", "CWE-95", `C:\w\v\sub\a.py`, 3)}, nil, nil, `C:\w\v`, "/s")
	if o.MarkersHit != 0 {
		t.Fatal("sub/a.py must not match a.py")
	}
	m := []Marker{{File: "sub/a.py", Line: 3, CWE: "CWE-95"}}
	o = Evaluate(baseCas, m, []core.Finding{fnd("ZS-PY-001", "CWE-95", `C:\w\v\sub\a.py`, 3)}, nil, nil, `C:\w\v`, "/s")
	if o.MarkersHit != 1 {
		t.Fatalf("%v", o.Reasons)
	}
}

func TestMarkerRegexpCRLF(t *testing.T) {
	line := "x = eval(a)  # zs-expect: CWE-95 ZS-PY-001\r"
	m := markerRe.FindStringSubmatch(line)
	if m == nil || m[1] != "CWE-95" || m[2] != "ZS-PY-001" {
		t.Fatalf("%v", m)
	}
}

func TestA4_XFileMechanism(t *testing.T) {
	c := Case{ID: "x", Mechanism: "xfile"}
	run := func(vuln, safe, mech, xvuln []core.Finding) Outcome {
		return EvaluateX(c, mk, vuln, safe, mech, xvuln, "/v", "/s")
	}
	// route 1: vulnerable/ with cross-file off misses a marker.
	if o := run([]core.Finding{hit}, nil, nil, nil); !o.Pass || !o.MechanismProven || !o.XFile {
		t.Fatalf("route 1: %+v", o)
	}
	// route 2: vulnerable/ off still hits, safe/ off has a wanted-CWE finding.
	if o := run([]core.Finding{hit}, nil, []core.Finding{fnd("ZS-PY-001", "CWE-95", "b.py", 9)}, []core.Finding{hit}); !o.Pass || !o.MechanismProven {
		t.Fatalf("route 2: %+v", o)
	}
	// neither route: failure message.
	wantReason(t, run([]core.Finding{hit}, nil, nil, []core.Finding{hit}), "mechanism xfile not proven")
}
