//go:build cgo

package sast

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/cache"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/walker"
)

const testLookingPy = `import pytest
from flask import request
import os


def test_runs_command():
    os.system(request.args["c"])
`

const plainPy = `from flask import request
import os


def run_command():
    os.system(request.args["c"])
`

func scanOne(t *testing.T, name, src string, opts Options) []core.Finding {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	sc := NewWithOptions(loadAllEmbeddedRules(t), dir, cache.NoopCache{}, cache.NoopASTCache{}, false, 0, opts)
	// Role is production: the path alone gives no hint (app/handlers.py).
	got, _, err := sc.Scan(context.Background(), []walker.FileEntry{
		{Path: path, Language: core.LangPython, Role: walker.RoleProduction},
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}


func TestContentRole_TestLookingFileIsDemotedToQuality(t *testing.T) {
	fs := scanOne(t, "handlers.py", testLookingPy, Options{})
	if len(fs) == 0 {
		t.Fatal("expected at least one finding on the os.system sink")
	}
	// Mirror the pipeline's default filter (excludeNonSecurityTiers) and the
	// IncludeHardening path.
	defaultShown, withHardening := 0, len(fs)
	for _, f := range fs {
		if f.Tier != core.TierQuality {
			t.Errorf("%s at line %d: tier = %q, want quality", f.RuleID, f.Location.StartLine, f.Tier)
		}
		if f.Metadata["role"] != "test" {
			t.Errorf("%s: Metadata[role] = %q, want test", f.RuleID, f.Metadata["role"])
		}
		if f.Tier.IsDefault() {
			defaultShown++
		}
	}
	if defaultShown != 0 {
		t.Errorf("default output would show %d findings, want 0", defaultShown)
	}
	if withHardening != len(fs) {
		t.Errorf("IncludeHardening must keep all %d findings", len(fs))
	}
}

func TestContentRole_PlainFileKeepsSecurityTier(t *testing.T) {
	fs := scanOne(t, "handlers.py", plainPy, Options{})
	if len(fs) == 0 {
		t.Fatal("expected a finding on the os.system sink")
	}
	for _, f := range fs {
		if f.Metadata["role"] == "test" {
			t.Errorf("%s: production file tagged role=test", f.RuleID)
		}
	}
	var def int
	for _, f := range fs {
		if f.Tier.IsDefault() {
			def++
		}
	}
	if def == 0 {
		t.Error("no default-tier finding on a plain production file")
	}
}

func TestContentRole_LegacyDoesNotDemote(t *testing.T) {
	fs := scanOne(t, "handlers.py", testLookingPy, Options{Precision: "legacy"})
	if len(fs) == 0 {
		t.Fatal("expected findings")
	}
	for _, f := range fs {
		if f.Metadata["role"] == "test" {
			t.Errorf("%s: legacy mode must not tag role=test", f.RuleID)
		}
	}
	var def int
	for _, f := range fs {
		if f.Tier.IsDefault() {
			def++
		}
	}
	if def == 0 {
		t.Error("legacy mode: expected default-tier findings kept")
	}
}
