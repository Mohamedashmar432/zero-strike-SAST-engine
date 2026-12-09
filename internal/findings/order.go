package findings

import (
	"sort"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// SortStable orders findings deterministically (file, position, rule,
// fingerprint, message) so first-wins deduplication does not depend on
// goroutine arrival order.
func SortStable(fs []core.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := &fs[i], &fs[j]
		af, bf := strings.ReplaceAll(a.Location.File, "\\", "/"), strings.ReplaceAll(b.Location.File, "\\", "/")
		if af != bf {
			return af < bf
		}
		if a.Location.StartLine != b.Location.StartLine {
			return a.Location.StartLine < b.Location.StartLine
		}
		if a.Location.StartCol != b.Location.StartCol {
			return a.Location.StartCol < b.Location.StartCol
		}
		if a.Location.EndLine != b.Location.EndLine {
			return a.Location.EndLine < b.Location.EndLine
		}
		if a.Location.EndCol != b.Location.EndCol {
			return a.Location.EndCol < b.Location.EndCol
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Fingerprint != b.Fingerprint {
			return a.Fingerprint < b.Fingerprint
		}
		return a.Message < b.Message
	})
}
