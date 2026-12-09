//go:build cgo

package pipeline_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/pipeline"
)

func TestDisabledRules_DisablesRule(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte("x = eval(input())\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scan := func(disabled []string) map[string]bool {
		pipe, err := pipeline.New(pipeline.ScanConfig{RootPath: root, WorkerCount: 1, NoCache: true, DisabledRules: disabled})
		if err != nil {
			t.Fatal(err)
		}
		res, err := pipe.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]bool{}
		for _, f := range res.Findings {
			ids[f.RuleID] = true
		}
		return ids
	}
	base := scan(nil)
	if len(base) == 0 {
		t.Fatal("baseline scan produced no findings; test is vacuous")
	}
	var victim string
	for id := range base {
		victim = id
		break
	}
	after := scan([]string{victim})
	if after[victim] {
		t.Fatalf("rule %s still fired with DisabledRules set", victim)
	}
	for id := range base {
		if id != victim && !after[id] {
			t.Errorf("rule %s vanished though only %s was disabled", id, victim)
		}
	}
}
