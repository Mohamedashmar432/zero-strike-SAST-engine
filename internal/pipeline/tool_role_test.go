package pipeline_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/pipeline"
)

// A generic name-only secret in a CLI tool is demoted (never dropped); a
// provider-format key in the same file is not; a generic secret in a file
// with a tool directory but no content signal is not.
func TestToolRoleSecretsDemotion(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"utils/probe.py":  "#!/usr/bin/env python3\nCFG = \"api_key=aB3xZ9kLmN2pQrStUvWxYz\"\nKEY = \"AKIAQWERTYUIOPASDFGH\"\n",
		"utils/helper.py": "CFG = \"api_key=Qw7Er5TyU1iOp3AsDf9G\"\n",
	}
	for rel, c := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := pipeline.New(pipeline.ScanConfig{RootPath: root, WorkerCount: 1, NoCache: true, EnableSecrets: true, IncludeHardening: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{} // "<file>|<rule>" -> demoted
	for _, f := range res.Findings {
		if f.Kind == core.FindingKindSecret {
			got[filepath.Base(f.Location.File)+"|"+f.RuleID] = !f.Tier.IsDefault() && f.Metadata["role"] == "tool"
		}
	}
	if d, ok := got["probe.py|ZS-SEC-003"]; !ok || !d {
		t.Errorf("generic api key in tool must be present and demoted: %v", got)
	}
	if d, ok := got["probe.py|ZS-SEC-001"]; !ok || d {
		t.Errorf("provider-format key must be present and not demoted: %v", got)
	}
	if d, ok := got["helper.py|ZS-SEC-003"]; !ok || d {
		t.Errorf("directory alone must not demote: %v", got)
	}
}
