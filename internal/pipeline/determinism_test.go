//go:build cgo

package pipeline_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/pipeline"
)

// buildDeterminismTree copies up to 12 Python/JS/Java fixtures into a temp tree.
func buildDeterminismTree(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	n := 0
	limit := map[string]int{"python": 5, "js": 9, "java": 12}
	for _, dir := range []string{"python", "js", "java"} {
		src := filepath.Join("..", "..", "testdata", dir)
		_ = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || n >= limit[dir] {
				return nil
			}
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				return nil
			}
			if werr := os.WriteFile(filepath.Join(dst, dir+"_"+d.Name()), b, 0o644); werr == nil {
				n++
			}
			return nil
		})
	}
	if n < 6 {
		t.Fatalf("fixture tree too small: %d files", n)
	}
	return dst
}

func scanBytes(t *testing.T, root string, workers int) []byte {
	t.Helper()
	pipe, err := pipeline.New(pipeline.ScanConfig{RootPath: root, WorkerCount: workers, NoCache: true})
	if err != nil {
		t.Fatalf("pipeline.New: %v", err)
	}
	res, err := pipe.Run(context.Background())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for i := range res.Findings {
		res.Findings[i].ID = ""
	}
	b, err := json.Marshal(struct {
		F any
		D any
	}{res.Findings, res.Diagnostics})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestScanDeterministic(t *testing.T) {
	root := buildDeterminismTree(t)
	for i := 0; i < 5; i++ {
		a := scanBytes(t, root, 1)
		b := scanBytes(t, root, 8)
		if string(a) != string(b) {
			t.Fatalf("iteration %d: workers=1 and workers=8 differ", i)
		}
	}
}
