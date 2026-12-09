package findings

import (
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

func TestSortStable(t *testing.T) {
	mk := func(file string, line int, rule, msg string) core.Finding {
		return core.Finding{RuleID: rule, Message: msg, Location: core.Location{File: file, StartLine: line}}
	}
	fs := []core.Finding{mk("b.py", 1, "R1", "x"), mk(`a\z.py`, 9, "R1", "x"), mk("a/z.py", 2, "R2", "y"), mk("a/z.py", 2, "R1", "y"), mk("a/z.py", 2, "R1", "x")}
	SortStable(fs)
	want := [][3]string{{"a/z.py", "R1", "x"}, {"a/z.py", "R1", "y"}, {"a/z.py", "R2", "y"}}
	for i, w := range want {
		g := fs[i]
		if g.Location.File != w[0] || g.RuleID != w[1] || g.Message != w[2] {
			t.Fatalf("pos %d: got %v", i, g)
		}
	}
	if fs[3].Location.StartLine != 9 || fs[4].Location.File != "b.py" {
		t.Fatalf("tail order wrong: %v %v", fs[3], fs[4])
	}
}
