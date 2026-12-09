//go:build cgo

package sast

import (
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

func init() {
	ExtractFactsHook = taint.ExtractFacts
	SolveHook = xfile.Solve
}
