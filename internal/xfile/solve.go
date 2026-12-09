package xfile

import (
	"fmt"
	"sync"
)

const (
	maxRounds = 8 // per fixpoint pass
	maxPasses = 4 // cap-and-retry passes before giving up on convergence
)

// solver holds the state of one Solve run. Every iteration is over slices in
// (file, func)/(file, call) order, never over a map, so the result does not
// depend on map order or on the order files were handed to NewIndex.
type solver struct {
	x *ProjectIndex
	r *Resolution

	sum    map[FuncRef]Summary
	has    map[FuncRef]bool
	capped map[FuncRef]bool // summary fixpoint did not converge: treated as unresolved and open
	in     map[FuncRef][]Fact
	open   map[FuncRef]bool
	types  map[string]TypeInfo // Java types by simple name (see typeinfo.go)

	overflow int // summary parameter-set overflows (diagnostic only)
	diags    []string
}

var (
	diagMu sync.Mutex
	diags  = map[*ProjectIndex][]string{}
)

// Diagnostics returns the informational messages Solve produced for x.
func (x *ProjectIndex) Diagnostics() []string {
	diagMu.Lock()
	defer diagMu.Unlock()
	return append([]string(nil), diags[x]...)
}

func (s *solver) fn(f FuncRef) *Func { return &s.x.Files[f.File].Funcs[f.Func] }

// forEachFunc visits every function in (file, func) order.
func (s *solver) forEachFunc(visit func(f FuncRef)) {
	for fi, file := range s.x.Files {
		for i := range file.Funcs {
			visit(FuncRef{File: fi, Func: i})
		}
	}
}

// Solve runs the return-summary fixpoint, computes openness and the incoming
// parameter facts, and returns one FileView per file (keyed by relative path).
func Solve(x *ProjectIndex, r *Resolution) map[string]FileView {
	if r == nil {
		r = NewResolution()
	}
	s := &solver{
		x: x, r: r,
		sum:    map[FuncRef]Summary{},
		has:    map[FuncRef]bool{},
		capped: map[FuncRef]bool{},
		in:     map[FuncRef][]Fact{},
		open:   map[FuncRef]bool{},
	}
	s.types = s.buildTypes()
	s.solveSummaries()
	s.computeOpen()
	s.solveIncoming()
	views := s.buildViews()
	diagMu.Lock()
	diags[x] = s.diags
	diagMu.Unlock()
	return views
}

// solveSummaries is step 1: bottom-up return summaries, max 8 rounds per pass.
// A function still changing in a pass's last round is capped (its calls count
// as unresolved, it is open) and the fixpoint reruns without it.
func (s *solver) solveSummaries() {
	cappedAtStart := len(s.capped)
	for pass := 0; pass < maxPasses; pass++ {
		last := s.summaryRounds()
		if len(last) == 0 {
			break
		}
		for _, f := range last {
			s.capped[f] = true
		}
	}
	if n := len(s.capped) - cappedAtStart; n > 0 {
		s.diags = append(s.diags, fmt.Sprintf(
			"xfile: return-summary fixpoint hit its %d-round cap; %d function(s) fall back to unresolved calls and open parameters", maxRounds, n))
	}
	if s.overflow > 0 {
		s.diags = append(s.diags, fmt.Sprintf(
			"xfile: a return summary referenced more than %d parameters and was widened to Weak", maxSummaryParams))
	}
}

// summaryRounds runs up to maxRounds rounds and returns the functions that
// changed in the last round when the cap was hit, or nil on convergence.
func (s *solver) summaryRounds() []FuncRef {
	var changed []FuncRef
	for round := 0; round < maxRounds; round++ {
		changed = changed[:0]
		s.forEachFunc(func(f FuncRef) {
			if s.capped[f] {
				return
			}
			ns := s.composeDep(f.File, s.fn(f).Ret, 0)
			if !s.has[f] || !summaryEqual(s.sum[f], ns) {
				s.sum[f], s.has[f] = ns, true
				changed = append(changed, f)
			}
		})
		if len(changed) == 0 {
			return nil
		}
	}
	return append([]FuncRef(nil), changed...)
}

// openDefault is today's behaviour for a parameter nobody proves anything
// about: Weak in a file with no high-confidence framework, Bottom in one.
func (s *solver) openDefault(file int) Fact {
	if len(s.x.Files[file].HighFrameworks) == 0 {
		return Fact{Level: Weak}
	}
	return Fact{}
}

func entryFact(l Level) Fact {
	if l == Strong || l == Weak {
		return Fact{Level: l}
	}
	return Fact{}
}

// eff is the effective fact of parameter p of f: the join of the incoming
// facts, OpenDefault when f is open, and the framework entry level.
func (s *solver) eff(f FuncRef, p int) Fact {
	var out Fact
	if in := s.in[f]; p < len(in) {
		out = in[p]
	}
	if s.open[f] {
		out = out.Join(s.openDefault(f.File))
	}
	if fn := s.fn(f); p < len(fn.Entry) {
		out = out.Join(entryFact(fn.Entry[p]))
	}
	return out
}

// solveIncoming is step 3: top-down incoming facts, max 8 rounds per pass; the
// functions still changing at the cap become open and the pass reruns.
func (s *solver) solveIncoming() {
	forced := 0
	for pass := 0; pass < maxPasses; pass++ {
		last := s.incomingRounds()
		if len(last) == 0 {
			break
		}
		for _, f := range last {
			if !s.open[f] {
				s.open[f] = true
				forced++
			}
		}
	}
	if forced > 0 {
		s.diags = append(s.diags, fmt.Sprintf(
			"xfile: incoming-parameter fixpoint hit its %d-round cap; %d function(s) fall back to open parameters", maxRounds, forced))
	}
}

func (s *solver) incomingRounds() []FuncRef {
	var last []FuncRef
	for round := 0; round < maxRounds; round++ {
		seen := map[FuncRef]bool{}
		var changed []FuncRef
		for fi, file := range s.x.Files {
			for ci := range file.Calls {
				ref := CallRef{File: fi, Call: ci}
				for _, t := range s.r.Targets[ref] {
					if s.propagate(fi, ci, t) && !seen[t] {
						seen[t] = true
						changed = append(changed, t)
					}
				}
			}
		}
		if len(changed) == 0 {
			return nil
		}
		last = changed
	}
	return last
}

// callerEff returns the facts of the call's enclosing function parameters.
func (s *solver) paramFact(fi, fn, p int) Fact {
	if fn < 0 {
		return Fact{}
	}
	return s.eff(FuncRef{File: fi, Func: fn}, p)
}

// propagate joins the facts of call (fi, ci)'s arguments into target t's
// incoming facts and reports whether any changed.
func (s *solver) propagate(fi, ci int, t FuncRef) bool {
	file := s.x.Files[fi]
	c := &file.Calls[ci]
	tf := s.fn(t)
	shift := s.r.ArgShift[CallRef{File: fi, Call: ci}]
	in := s.in[t]
	if in == nil && len(tf.Params) > 0 {
		in = make([]Fact, len(tf.Params))
		s.in[t] = in
	}
	changed := false
	for p := range tf.Params {
		if p < shift {
			continue // receiver: self/cls are always OpenDefault
		}
		var f Fact
		if deps, ok := argDeps(c, tf, shift, p); ok {
			for _, d := range deps {
				f = f.Join(s.factDep(fi, c.Func, d, 0))
			}
		} else if c.Spread {
			f = Fact{Level: Weak} // unknown position: never guess clean
		} else {
			continue
		}
		if f.Level >= Weak && t.File != fi {
			f.XFile = true
		}
		if nf := in[p].Join(f); nf != in[p] {
			in[p] = nf
			changed = true
		}
	}
	return changed
}

// factDep evaluates a Dep in the caller's environment.
func (s *solver) factDep(fi, fn int, d Dep, depth int) Fact {
	if d.Const || s.memberClean(fi, fn, d.Member) {
		return Fact{Level: Clean}
	}
	if depth > maxComposeDepth {
		return Fact{Level: Weak}
	}
	var out Fact
	if d.Source {
		out = out.Join(Fact{Level: Strong})
	}
	if d.Weak {
		out = out.Join(Fact{Level: Weak})
	}
	for _, p := range d.Params {
		out = out.Join(s.paramFact(fi, fn, p))
	}
	for _, ci := range d.Calls {
		out = out.Join(s.callFact(fi, fn, ci, depth+1))
	}
	if d.San != nil {
		var san Fact
		if d.San.Source {
			san = san.Join(Fact{Level: Strong})
		}
		if d.San.Weak {
			san = san.Join(Fact{Level: Weak})
		}
		for _, p := range d.San.Params {
			san = joinCovered(san, s.paramFact(fi, fn, p))
		}
		for _, ci := range d.San.Calls {
			san = joinCovered(san, s.callFact(fi, fn, ci, depth+1))
		}
		if san.Level >= Weak {
			out = out.Join(Fact{Res: san.Level, Except: d.San.Kinds})
		}
	}
	return out
}

// joinCovered folds a value that is about to pass through a sanitizer into san:
// its raw level and any residual it already had.
func joinCovered(san, a Fact) Fact {
	san = san.Join(Fact{Level: a.Level})
	if a.Res >= Weak {
		san = san.Join(Fact{Level: a.Res})
	}
	return san
}

// callFact is the fact of a call expression's value.
func (s *solver) callFact(fi, fn, ci, depth int) Fact {
	c := &s.x.Files[fi].Calls[ci]
	ts := s.usableTargets(fi, ci)
	if ts == nil {
		var out Fact
		for _, a := range c.Args {
			out = out.Join(s.factDep(fi, fn, a, depth))
		}
		for _, a := range c.KwArgs {
			out = out.Join(s.factDep(fi, fn, a, depth))
		}
		return out
	}
	shift := s.r.ArgShift[CallRef{File: fi, Call: ci}]
	var out Fact
	for _, t := range ts {
		if !s.has[t] {
			continue
		}
		tf := s.fn(t)
		args := make([]Fact, len(tf.Params))
		for p := range tf.Params {
			deps, ok := argDeps(c, tf, shift, p)
			if !ok {
				args[p] = Fact{Level: Weak} // missing argument or receiver
				continue
			}
			var f Fact
			for _, d := range deps {
				f = f.Join(s.factDep(fi, fn, d, depth))
			}
			args[p] = f
		}
		out = out.Join(s.sum[t].Apply(args, t.File == fi))
	}
	return out
}
