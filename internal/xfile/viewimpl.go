package xfile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/fwdetect"
)

type calleeInfo struct {
	sum   Summary
	shift int
}

// fileView is the FileView of one file, fully materialised at Solve time and
// immutable afterwards (safe for the parallel pass-2 workers).
type fileView struct {
	seeds   map[string][]Fact
	callees map[string]calleeInfo
	bases   map[string][]string
	frames  []string
	digest  string
	types   map[string]TypeInfo // shared by every view; never written after Solve
}

func (v *fileView) TypeInfo(simpleName string) (TypeInfo, bool) {
	t, ok := v.types[simpleName]
	if !ok {
		return TypeInfo{}, false
	}
	t.Clean = append([]string(nil), t.Clean...)
	return t, true
}

func (v *fileView) ParamSeeds(fnKey string) ([]Fact, bool) {
	f, ok := v.seeds[fnKey]
	if !ok {
		return nil, false
	}
	return append([]Fact(nil), f...), true
}

func (v *fileView) Callee(callKey string) (Summary, int, bool) {
	c, ok := v.callees[callKey]
	if !ok {
		return Summary{}, 0, false
	}
	return cloneSummary(c.sum), c.shift, true
}

// InheritedBases and InheritedFrameworks are filled by WP12; until then they
// report nothing.
func (v *fileView) InheritedBases(classKey string) []string {
	return append([]string(nil), v.bases[classKey]...)
}
func (v *fileView) InheritedFrameworks() []string { return append([]string(nil), v.frames...) }
func (v *fileView) DepsDigest() string            { return v.digest }

func isReceiverParam(lang core.Language, name string) bool {
	return lang == core.LangPython && (name == "self" || name == "cls")
}

// seedsFor is the step-4 ParamSeeds of one function: eff per parameter, Bottom
// mapped to Clean for a closed function, self/cls always OpenDefault.
func (s *solver) seedsFor(f FuncRef) []Fact {
	fn := s.fn(f)
	file := s.x.Files[f.File]
	out := make([]Fact, len(fn.Params))
	open := s.open[f]
	for p := range fn.Params {
		e := s.eff(f, p)
		if isReceiverParam(file.Lang, fn.Params[p]) {
			e = e.Join(s.openDefault(f.File))
		} else if !open && e.Level == Bottom {
			e.Level = Clean
		}
		out[p] = e
	}
	return out
}

// calleeFor is the step-4 Callee of one call: the unique target's summary, or
// the join of an overload set's summaries. Unresolved and capped calls give
// ok=false.
func (s *solver) calleeFor(fi, ci int) (calleeInfo, bool) {
	ts := s.usableTargets(fi, ci)
	if ts == nil {
		return calleeInfo{}, false
	}
	var acc sumAcc
	for _, t := range ts {
		if !s.has[t] {
			return calleeInfo{}, false
		}
		sm := cloneSummary(s.sum[t])
		if t.File != fi {
			sm.XFile = true
		}
		acc.add(sm, nil)
	}
	return calleeInfo{sum: acc.result(), shift: s.r.ArgShift[CallRef{File: fi, Call: ci}]}, true
}

// inheritEvidence fills v.bases and v.frames for file fi: for every class with
// project ancestors, the external base names of its chain (so a class deriving
// a project base that derives View is seen as a View), and the high-confidence
// frameworks of the ancestors' files whose profiles key on those names.
func (s *solver) inheritEvidence(fi int, v *fileView) {
	file := s.x.Files[fi]
	frames := map[string]bool{}
	for ci := range file.Classes {
		ref := ClassRef{File: fi, Class: ci}
		anc := s.r.Ancestors[ref]
		ext := s.r.ExternalBases[ref]
		if len(anc) == 0 || len(ext) == 0 {
			continue
		}
		v.bases[file.Classes[ci].Key] = append([]string(nil), ext...)
		for _, a := range anc {
			if a.File < 0 || a.File >= len(s.x.Files) {
				continue
			}
			for _, name := range s.x.Files[a.File].HighFrameworks {
				if frames[name] {
					continue
				}
				if p := fwdetect.ProfileFor(name); p != nil && p.ClassBaseMatches(ext) {
					frames[name] = true
				}
			}
		}
	}
	for n := range frames {
		v.frames = append(v.frames, n)
	}
	sort.Strings(v.frames)
}

func (s *solver) buildViews() map[string]FileView {
	views := make(map[string]FileView, len(s.x.Files))
	for fi, file := range s.x.Files {
		v := &fileView{
			seeds:   map[string][]Fact{},
			callees: map[string]calleeInfo{},
			bases:   map[string][]string{},
			types:   s.types,
		}
		s.inheritEvidence(fi, v)
		type seedRow struct {
			Key   string
			Seeds []Fact
		}
		type calleeRow struct {
			Key   string
			Sum   Summary
			Shift int
		}
		var seedRows []seedRow
		var calleeRows []calleeRow
		for i := range file.Funcs {
			fn := &file.Funcs[i]
			sd := s.seedsFor(FuncRef{File: fi, Func: i})
			v.seeds[fn.Key] = sd
			seedRows = append(seedRows, seedRow{fn.Key, sd})
		}
		for ci := range file.Calls {
			if info, ok := s.calleeFor(fi, ci); ok {
				key := file.Calls[ci].Key
				v.callees[key] = info
				calleeRows = append(calleeRows, calleeRow{key, info.sum, info.shift})
			}
		}
		sort.SliceStable(seedRows, func(i, j int) bool { return seedRows[i].Key < seedRows[j].Key })
		sort.SliceStable(calleeRows, func(i, j int) bool { return calleeRows[i].Key < calleeRows[j].Key })
		b, err := json.Marshal(struct {
			Seeds   []seedRow
			Callees []calleeRow
			Bases   map[string][]string
			Frames  []string
			Types   map[string]TypeInfo `json:",omitempty"`
		}{seedRows, calleeRows, v.bases, v.frames, v.types})
		if err == nil {
			sum := sha256.Sum256(b)
			v.digest = hex.EncodeToString(sum[:])
		}
		views[file.Path] = v
	}
	return views
}
