package xfile

import "reflect"

// maxSummaryParams caps a summary's parameter set; an overflow degrades to a
// Weak summary (today's behaviour) and is reported as a diagnostic.
const maxSummaryParams = 32

// maxComposeDepth bounds the nesting of call-argument composition. Extraction
// builds argument deps as trees, so this only guards against malformed facts.
const maxComposeDepth = 64

// sumAcc accumulates a join of summaries; `set` distinguishes "nothing yet"
// from an empty summary so Const-ness (an AND) starts correctly.
type sumAcc struct {
	set bool
	s   Summary
}

func (a *sumAcc) add(b Summary, ov *int) {
	if !a.set {
		a.s, a.set = cloneSummary(b), true
		return
	}
	a.s = joinSummary(a.s, b, ov)
}

func (a *sumAcc) result() Summary {
	if !a.set {
		return Summary{}
	}
	return a.s
}

func cloneSummary(s Summary) Summary {
	out := s
	out.Params = append([]int(nil), s.Params...)
	if len(out.Params) == 0 {
		out.Params = nil
	}
	if s.San != nil {
		sc := *s.San
		sc.Params = append([]int(nil), s.San.Params...)
		if len(sc.Params) == 0 {
			sc.Params = nil
		}
		out.San = &sc
	}
	return out
}

// capParams applies the parameter-set cap. ov counts overflows.
func capParams(p []int, weak *bool, ov *int) []int {
	if len(p) > maxSummaryParams {
		*weak = true
		if ov != nil {
			*ov++
		}
		return nil
	}
	return p
}

// joinSan merges two sanitizer parts: raw sets union, kinds intersect (a
// sanitizer counts only if every path applies it). A nil side adds nothing.
func joinSan(a, b *SanSummary, ov *int) *SanSummary {
	switch {
	case a == nil && b == nil:
		return nil
	case a == nil:
		c := *b
		c.Params = append([]int(nil), b.Params...)
		return &c
	case b == nil:
		c := *a
		c.Params = append([]int(nil), a.Params...)
		return &c
	}
	out := &SanSummary{Kinds: a.Kinds & b.Kinds, Src: a.Src || b.Src, Weak: a.Weak || b.Weak}
	out.Params = sortUniqueInts(append(append([]int(nil), a.Params...), b.Params...))
	out.Params = capParams(out.Params, &out.Weak, ov)
	return out
}

// joinSummary is the join of two return summaries: Const only if both are,
// Src/Weak OR, Params union, San by joinSan.
func joinSummary(a, b Summary, ov *int) Summary {
	out := Summary{
		Const: a.Const && b.Const,
		Src:   a.Src || b.Src,
		Weak:  a.Weak || b.Weak,
		XFile: a.XFile || b.XFile,
	}
	out.Params = sortUniqueInts(append(append([]int(nil), a.Params...), b.Params...))
	out.Params = capParams(out.Params, &out.Weak, ov)
	out.San = joinSan(a.San, b.San, ov)
	if out.Const {
		// a constant carries nothing else
		out.Src, out.Weak, out.Params, out.San = false, false, nil, nil
	}
	return out
}

func summaryEqual(a, b Summary) bool { return reflect.DeepEqual(a, b) }

func sanEmpty(s *SanSummary) bool {
	return s == nil || (!s.Src && !s.Weak && len(s.Params) == 0)
}

// foldIntoSan adds every raw and sanitised contribution of s into dst, which
// covers dst.Kinds. The inner summary's own sanitiser kinds are dropped in
// favour of dst's: conservative, since both sanitisers were applied.
func foldIntoSan(dst *SanSummary, s Summary, ov *int) {
	if s.Const {
		return
	}
	dst.Src = dst.Src || s.Src
	dst.Weak = dst.Weak || s.Weak
	p := append(append([]int(nil), dst.Params...), s.Params...)
	if s.San != nil {
		dst.Src = dst.Src || s.San.Src
		dst.Weak = dst.Weak || s.San.Weak
		p = append(p, s.San.Params...)
	}
	dst.Params = capParams(sortUniqueInts(p), &dst.Weak, ov)
}

// composeDep evaluates a Dep of a function in file fi into a Summary over that
// function's own parameters.
func (s *solver) composeDep(fi int, d Dep, depth int) Summary {
	if d.Const {
		return Summary{Const: true}
	}
	if depth > maxComposeDepth {
		return Summary{Weak: true}
	}
	var acc sumAcc
	if d.Source || d.Weak || len(d.Params) > 0 {
		acc.add(Summary{Src: d.Source, Weak: d.Weak, Params: sortUniqueInts(d.Params)}, &s.overflow)
	}
	for _, ci := range d.Calls {
		acc.add(s.callSummary(fi, ci, depth+1), &s.overflow)
	}
	out := acc.result()
	if d.San != nil {
		san := &SanSummary{Kinds: d.San.Kinds, Src: d.San.Source, Weak: d.San.Weak, Params: sortUniqueInts(d.San.Params)}
		for _, ci := range d.San.Calls {
			foldIntoSan(san, s.callSummary(fi, ci, depth+1), &s.overflow)
		}
		if !sanEmpty(san) {
			out.San = joinSan(out.San, san, &s.overflow)
			out.Const = false
		}
	}
	return out
}

// usableTargets returns the call's resolved targets when every one of them is
// known and not capped, else nil (the call is treated as unresolved).
func (s *solver) usableTargets(fi, ci int) []FuncRef {
	ts := s.r.Targets[CallRef{File: fi, Call: ci}]
	if len(ts) == 0 {
		return nil
	}
	for _, t := range ts {
		if s.capped[t] {
			return nil
		}
	}
	return ts
}

// argDep returns the argument Dep feeding parameter p of target t, and whether
// one exists. Positional arguments map by index+shift, keyword arguments by
// parameter name, a variadic last parameter takes the rest. p < shift is the
// receiver, which has no argument expression.
func argDeps(c *CallSite, t *Func, shift, p int) (deps []Dep, found bool) {
	a := p - shift
	if a < 0 {
		return nil, false
	}
	if a < len(c.Args) {
		if t.Variadic && p == len(t.Params)-1 {
			return c.Args[a:], true
		}
		return c.Args[a : a+1], true
	}
	if p < len(t.Params) {
		for i, n := range c.KwNames {
			if n == t.Params[p] && i < len(c.KwArgs) {
				return c.KwArgs[i : i+1], true
			}
		}
	}
	return nil, false
}

// callSummary is the value a call expression contributes, as a Summary over the
// enclosing function's parameters.
func (s *solver) callSummary(fi, ci, depth int) Summary {
	c := &s.x.Files[fi].Calls[ci]
	ts := s.usableTargets(fi, ci)
	if ts == nil {
		return s.unresolvedSummary(fi, c, depth)
	}
	shift := s.r.ArgShift[CallRef{File: fi, Call: ci}]
	var acc sumAcc
	for _, t := range ts {
		if !s.has[t] {
			continue // no summary yet this round: contributes nothing
		}
		acc.add(s.substitute(fi, c, t, shift, depth), &s.overflow)
	}
	return acc.result()
}

func (s *solver) unresolvedSummary(fi int, c *CallSite, depth int) Summary {
	var acc sumAcc
	for _, a := range c.Args {
		acc.add(s.composeDep(fi, a, depth), &s.overflow)
	}
	for _, a := range c.KwArgs {
		acc.add(s.composeDep(fi, a, depth), &s.overflow)
	}
	return acc.result()
}

// substitute rewrites target t's summary at call c: each parameter of the
// summary is replaced by the summary of the argument that reaches it.
func (s *solver) substitute(fi int, c *CallSite, t FuncRef, shift, depth int) Summary {
	sum := s.sum[t]
	tf := &s.x.Files[t.File].Funcs[t.Func]
	if sum.Const {
		return Summary{Const: true}
	}
	argSum := func(p int) Summary {
		deps, ok := argDeps(c, tf, shift, p)
		if !ok {
			return Summary{Weak: true} // missing argument (or receiver) counts as Weak
		}
		var a sumAcc
		for _, d := range deps {
			a.add(s.composeDep(fi, d, depth), &s.overflow)
		}
		return a.result()
	}
	var acc sumAcc
	if sum.Src || sum.Weak {
		acc.add(Summary{Src: sum.Src, Weak: sum.Weak}, &s.overflow)
	}
	for _, p := range sum.Params {
		acc.add(argSum(p), &s.overflow)
	}
	out := acc.result()
	if sum.San != nil {
		san := &SanSummary{Kinds: sum.San.Kinds, Src: sum.San.Src, Weak: sum.San.Weak}
		for _, p := range sum.San.Params {
			foldIntoSan(san, argSum(p), &s.overflow)
		}
		if !sanEmpty(san) {
			out.San = joinSan(out.San, san, &s.overflow)
			out.Const = false
		}
	}
	if t.File != fi || sum.XFile {
		out.XFile = true
	}
	return out
}
