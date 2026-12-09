package xfile

import (
	"fmt"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// Summary is a function's return value as a symbolic expression over its
// parameters.
type Summary struct {
	Const, Src, Weak bool
	Params           []int
	San              *SanSummary
	XFile            bool
}

// SanSummary is the sanitizer-covered part of a Summary.
type SanSummary struct {
	Kinds     uint16
	Src, Weak bool
	Params    []int
}

func argFact(args []Fact, p int) Fact {
	if p < 0 || p >= len(args) {
		return Fact{Level: Weak}
	}
	return args[p]
}

// Apply evaluates the summary at a call site with the given argument facts.
func (s Summary) Apply(args []Fact, sameFile bool) Fact {
	if s.Const {
		return Fact{Level: Clean}
	}
	var out Fact
	if s.Src {
		out = out.Join(Fact{Level: Strong})
	}
	if s.Weak {
		out = out.Join(Fact{Level: Weak})
	}
	for _, p := range s.Params {
		out = out.Join(argFact(args, p))
	}
	if s.San != nil {
		var san Fact
		if s.San.Src {
			san = san.Join(Fact{Level: Strong})
		}
		if s.San.Weak {
			san = san.Join(Fact{Level: Weak})
		}
		for _, p := range s.San.Params {
			a := argFact(args, p)
			san = san.Join(Fact{Level: a.Level})
			if a.Res >= Weak {
				// the argument's own residual stays covered by what it already had
				// plus this sanitizer.
				san = san.Join(Fact{Level: a.Res})
			}
		}
		if san.Level >= Weak {
			out = out.Join(Fact{Res: san.Level, Except: s.San.Kinds})
		}
	}
	if out.Level >= Weak && (!sameFile || s.XFile) {
		out.XFile = true
	}
	return out
}

// FileView is the per-file window onto the cross-file solution. A nil view
// means cross-file analysis is off for the file.
type FileView interface {
	// ParamSeeds returns one effective Fact per parameter of the function at
	// fnKey; ok=false for a function the extractor skipped.
	ParamSeeds(fnKey string) ([]Fact, bool)
	// Callee returns the summary of the unique resolved target of the call at
	// callKey and the argument-to-parameter shift.
	Callee(callKey string) (s Summary, shift int, ok bool)
	InheritedBases(classKey string) []string
	InheritedFrameworks() []string
	DepsDigest() string
}

// TypeView is the optional part of a FileView that answers type questions
// (the Solve views implement it; a hand-built view need not). TypeInfo returns
// what the project knows about a Java type by simple name (enum,
// content-constrained members); ok=false for an unknown or ambiguous name.
type TypeView interface {
	TypeInfo(simpleName string) (TypeInfo, bool)
}

// NodeKey formats a node location the way Func.Key and CallSite.Key do.
func NodeKey(l core.Location) string {
	return fmt.Sprintf("%d:%d-%d:%d", l.StartLine, l.StartCol, l.EndLine, l.EndCol)
}
