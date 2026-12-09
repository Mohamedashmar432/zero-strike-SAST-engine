package xfile

import "sort"

// ProjectIndex is the sorted set of per-file facts.
type ProjectIndex struct {
	Root  string
	Files []*FileFacts // sorted by Path
	// ConfigFiles holds tsconfig.json, jsconfig.json and package.json bytes
	// keyed by root-relative forward-slash path. Populated by the scan driver
	// (WP5) in pass 1 and read by the JS/TS resolver (WP7). Nil means none.
	ConfigFiles map[string][]byte
	byPath      map[string]int
}

// NewIndex sorts files by Path (stable; the first of duplicate paths wins
// lookups) and builds the path lookup. The input slice is not modified.
func NewIndex(root string, files []*FileFacts) *ProjectIndex {
	fs := make([]*FileFacts, 0, len(files))
	for _, f := range files {
		if f != nil {
			fs = append(fs, f)
		}
	}
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Path < fs[j].Path })
	x := &ProjectIndex{Root: root, Files: fs, byPath: make(map[string]int, len(fs))}
	for i, f := range fs {
		if _, dup := x.byPath[f.Path]; !dup {
			x.byPath[f.Path] = i
		}
	}
	return x
}

// File returns the facts for path and its index in Files.
func (x *ProjectIndex) File(path string) (*FileFacts, int, bool) {
	i, ok := x.byPath[path]
	if !ok {
		return nil, -1, false
	}
	return x.Files[i], i, true
}
