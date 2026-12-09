//go:build cgo

package twin_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/pipeline"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/twin"
)

func scan(dir string, o twin.ScanOptions) ([]core.Finding, error) {
	pipe, err := pipeline.New(pipeline.ScanConfig{
		RootPath: dir, WorkerCount: 1, NoCache: true, DisabledRules: o.Disabled, Precision: o.Precision, CrossFile: o.CrossFile, EnableSecrets: true,
	})
	if err != nil {
		return nil, err
	}
	res, err := pipe.Run(context.Background())
	if err != nil {
		return nil, err
	}
	return res.Findings, nil
}

type caseReport struct {
	ID      string
	Pass    bool
	Outcome twin.Outcome
}

func TestTwins(t *testing.T) {
	root := filepath.Join("..", "..", "benchmark", "twins")
	cases, err := twin.LoadCases(root)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var reports []caseReport

	t.Run("cases", func(t *testing.T) {
		for _, c := range cases {
			t.Run(c.ID, func(t *testing.T) {
				t.Parallel()
				o, err := twin.Run(c, scan)
				if err != nil {
					t.Fatal(err)
				}
				mu.Lock()
				reports = append(reports, caseReport{c.ID, o.Pass, o})
				mu.Unlock()
				if c.KnownGap != nil && o.Pass {
					t.Logf("known gap %s (%s) still open: %v", c.ID, c.KnownGap.Ticket, o.Reasons)
				}
				if !o.Pass {
					for _, r := range o.Reasons {
						t.Error(r)
					}
				}
			})
		}
	})

	var markers, hit, safeFP, gaps, gapsFixed, xfile int
	byID := map[string]twin.Case{}
	for _, c := range cases {
		byID[c.ID] = c
	}
	for _, r := range reports {
		markers += r.Outcome.MarkersTotal
		hit += r.Outcome.MarkersHit
		safeFP += r.Outcome.SafeHits
		if r.Outcome.XFile && r.Outcome.MechanismProven {
			xfile++
		}
		if byID[r.ID].KnownGap != nil {
			gaps++
			if !r.Pass {
				gapsFixed++
			}
		}
	}
	t.Logf("TWIN SUMMARY pairs=%d markers=%d hit=%d safe_fp=%d gaps=%d gaps_fixed=%d xfile=%d",
		len(cases), markers, hit, safeFP, gaps, gapsFixed, xfile)
	if p := os.Getenv("ZS_TWIN_REPORT"); p != "" {
		data, _ := json.MarshalIndent(reports, "", "  ")
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Error(err)
		}
	}
}
