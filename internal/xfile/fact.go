// Package xfile holds the cross-file fact model: per-file facts, the project
// index, the resolver registry and the summaries a file view exposes. It
// imports only internal/core, internal/ir and the standard library.
package xfile

// Level is the taint lattice: Bottom < Clean < Weak < Strong.
type Level uint8

const (
	Bottom Level = iota
	Clean
	Weak
	Strong
)

// Fact is a value's taint. Level is raw taint; Res is the level of the part
// that went through a sanitizer covering the Except sink kinds; XFile marks a
// Weak/Strong contribution that crossed a file boundary.
type Fact struct {
	Level, Res Level
	Except     uint16
	XFile      bool
}

func maxLevel(a, b Level) Level {
	if a > b {
		return a
	}
	return b
}

// Join is the lattice join. Level and Res take the max; Except is the
// intersection when both sides carry a residual (Res >= Weak), else the
// Except of the side that has one (0 when neither does); XFile survives only
// from contributions that sit at the joined Level.
func (a Fact) Join(b Fact) Fact {
	out := Fact{Level: maxLevel(a.Level, b.Level), Res: maxLevel(a.Res, b.Res)}
	aRes, bRes := a.Res >= Weak, b.Res >= Weak
	switch {
	case aRes && bRes:
		out.Except = a.Except & b.Except
	case aRes:
		out.Except = a.Except
	case bRes:
		out.Except = b.Except
	}
	out.XFile = (a.XFile && a.Level == out.Level) || (b.XFile && b.Level == out.Level)
	return out
}
