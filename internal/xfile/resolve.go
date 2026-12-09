package xfile

import (
	"sort"
	"sync"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

type FuncRef struct{ File, Func int }
type CallRef struct{ File, Call int }
type ClassRef struct{ File, Class int }

// Resolution is what a language resolver proves about the project. Anything
// not present is unresolved and behaves as it does today.
type Resolution struct {
	Targets       map[CallRef][]FuncRef   // len > 1 only for same-arity overload joins
	ArgShift      map[CallRef]int         // parameter index = argument index + shift
	External      map[CallRef]bool        // unresolved and provably not project code
	NewOf         map[CallRef]ClassRef    // `new X()` / constructor call to its class
	Ancestors     map[ClassRef][]ClassRef // project ancestors, nearest first
	ExternalBases map[ClassRef][]string   // base names of the chain that are not project classes
}

// NewResolution returns an empty Resolution with every map allocated.
func NewResolution() *Resolution {
	return &Resolution{
		Targets:       map[CallRef][]FuncRef{},
		ArgShift:      map[CallRef]int{},
		External:      map[CallRef]bool{},
		NewOf:         map[CallRef]ClassRef{},
		Ancestors:     map[ClassRef][]ClassRef{},
		ExternalBases: map[ClassRef][]string{},
	}
}

// Merge folds o into r. Targets are unioned and sorted; for every other map a
// key already in r wins, so merging in a fixed order is deterministic.
func (r *Resolution) Merge(o *Resolution) {
	if o == nil {
		return
	}
	if r.Targets == nil {
		*r = *NewResolution()
	}
	for k, v := range o.Targets {
		merged := append(append([]FuncRef(nil), r.Targets[k]...), v...)
		sort.Slice(merged, func(i, j int) bool {
			if merged[i].File != merged[j].File {
				return merged[i].File < merged[j].File
			}
			return merged[i].Func < merged[j].Func
		})
		w := 0
		for i, f := range merged {
			if i == 0 || f != merged[w-1] {
				merged[w] = f
				w++
			}
		}
		r.Targets[k] = merged[:w]
	}
	for k, v := range o.ArgShift {
		if _, ok := r.ArgShift[k]; !ok {
			r.ArgShift[k] = v
		}
	}
	for k, v := range o.External {
		if v {
			r.External[k] = true
		}
	}
	for k, v := range o.NewOf {
		if _, ok := r.NewOf[k]; !ok {
			r.NewOf[k] = v
		}
	}
	for k, v := range o.Ancestors {
		if _, ok := r.Ancestors[k]; !ok {
			r.Ancestors[k] = append([]ClassRef(nil), v...)
		}
	}
	for k, v := range o.ExternalBases {
		if _, ok := r.ExternalBases[k]; !ok {
			r.ExternalBases[k] = append([]string(nil), v...)
		}
	}
}

var (
	regMu     sync.Mutex
	resolvers = map[core.Language]func(*ProjectIndex) *Resolution{}
)

// Register installs the resolver for a language; resolvers call it from init().
func Register(lang core.Language, fn func(*ProjectIndex) *Resolution) {
	regMu.Lock()
	defer regMu.Unlock()
	resolvers[lang] = fn
}

// ResolveAll runs every registered resolver, languages in sorted order, and
// merges the results.
func ResolveAll(x *ProjectIndex) *Resolution {
	regMu.Lock()
	langs := make([]string, 0, len(resolvers))
	for l := range resolvers {
		langs = append(langs, string(l))
	}
	sort.Strings(langs)
	fns := make([]func(*ProjectIndex) *Resolution, len(langs))
	for i, l := range langs {
		fns[i] = resolvers[core.Language(l)]
	}
	regMu.Unlock()
	out := NewResolution()
	for _, fn := range fns {
		out.Merge(fn(x))
	}
	return out
}
