package main

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func evFinding(level string) core.Finding {
	f := core.Finding{RuleID: "ZS-X-001"}
	if level != "" {
		core.SetEvidence(&f, level)
	}
	return f
}

func TestDecideExitCode_FailOnEvidence(t *testing.T) {
	m, d, c := core.EvidenceMatched, core.EvidenceDataFlow, core.EvidenceCrossFile
	cases := []struct {
		name     string
		findings []core.Finding
		flag     string
		upload   bool
		want     int
	}{
		{"no flag, none", nil, "", false, 0},
		{"no flag, matched exits 1", []core.Finding{evFinding(m)}, "", false, 1},
		{"no flag, unlabelled exits 1", []core.Finding{evFinding("")}, "", false, 1},
		{"matched flag, matched", []core.Finding{evFinding(m)}, m, false, 1},
		{"matched flag, unlabelled counts as matched", []core.Finding{evFinding("")}, m, false, 1},
		{"matched flag, none", nil, m, false, 0},
		{"data-flow flag, only matched", []core.Finding{evFinding(m), evFinding("")}, d, false, 0},
		{"data-flow flag, one data-flow", []core.Finding{evFinding(m), evFinding(d)}, d, false, 1},
		{"data-flow flag, cross-file", []core.Finding{evFinding(c)}, d, false, 1},
		{"cross-file flag, only data-flow", []core.Finding{evFinding(d)}, c, false, 0},
		{"cross-file flag, cross-file", []core.Finding{evFinding(c)}, c, false, 1},
		{"upload failure wins, no flag", nil, "", true, 2},
		{"upload failure wins over findings", []core.Finding{evFinding(c)}, d, true, 2},
	}
	for _, tc := range cases {
		if got := decideExitCode(tc.findings, tc.flag, tc.upload); got != tc.want {
			t.Errorf("%s: decideExitCode = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestParseFailOnEvidence(t *testing.T) {
	for _, ok := range []string{"", "matched", "data-flow", "cross-file-flow"} {
		if got, err := parseFailOnEvidence(ok); err != nil || got != ok {
			t.Errorf("parseFailOnEvidence(%q) = %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"verified", "Matched", "dataflow", "none"} {
		if _, err := parseFailOnEvidence(bad); err == nil {
			t.Errorf("parseFailOnEvidence(%q) accepted, want usage error", bad)
		}
	}
}
