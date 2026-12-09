package xfile

import (
	"encoding/json"
	"path"
	"sort"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// jsProbeExts is the extension probe order for extension-less specifiers.
var jsProbeExts = []string{".ts", ".tsx", ".js", ".mjs", ".cjs"}

func isJSTSExt(e string) bool {
	switch e {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx":
		return true
	}
	return false
}

// specKind classifies a resolved import specifier.
type specKind uint8

const (
	specUnknown  specKind = iota // could not be proven either way
	specFile                     // resolved to a project file
	specExternal                 // a package outside the project
)

type specResult struct {
	kind specKind
	file int
}

type workspacePkg struct {
	name, dir, main string
}

// jsModules is the module table: file lookup, config discovery and specifier
// resolution for JavaScript and TypeScript.
type jsModules struct {
	files   map[string]int // path -> index into ProjectIndex.Files
	cfgs    map[string]*tsConfig
	cfgDirs map[string]*tsConfig // dir -> nearest config (nil = none), memoised
	pkgs    []workspacePkg
	memo    map[string]specResult
}

func newJSModules(x *ProjectIndex) *jsModules {
	m := &jsModules{
		files:   map[string]int{},
		cfgs:    map[string]*tsConfig{},
		cfgDirs: map[string]*tsConfig{},
		memo:    map[string]specResult{},
	}
	for i, f := range x.Files {
		if f.Lang != core.LangJavaScript && f.Lang != core.LangTypeScript {
			continue
		}
		if strings.HasSuffix(f.Path, ".d.ts") || !isJSTSExt(path.Ext(f.Path)) {
			continue
		}
		if _, dup := m.files[f.Path]; !dup {
			m.files[f.Path] = i
		}
	}
	keys := make([]string, 0, len(x.ConfigFiles))
	for k := range x.ConfigFiles {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch path.Base(k) {
		case "tsconfig.json", "jsconfig.json":
			if cfg := parseTSConfig(k, x.ConfigFiles[k]); cfg != nil {
				m.cfgs[k] = cfg
			}
		case "package.json":
			var pj struct {
				Name string `json:"name"`
				Main string `json:"main"`
			}
			if json.Unmarshal(x.ConfigFiles[k], &pj) != nil || pj.Name == "" {
				continue
			}
			dir := path.Dir(k)
			if dir == "." {
				dir = ""
			}
			m.pkgs = append(m.pkgs, workspacePkg{name: pj.Name, dir: dir, main: pj.Main})
		}
	}
	return m
}

// probe resolves a root-relative path without extension logic beyond the
// documented rules: an exact file when the path carries a JS/TS extension
// (a .js specifier may name its .ts source), else the extension probe, then
// the directory index.
func (m *jsModules) probe(p string) (int, bool) {
	if p == ".." || strings.HasPrefix(p, "../") {
		return 0, false
	}
	if e := path.Ext(p); isJSTSExt(e) {
		if i, ok := m.files[p]; ok {
			return i, true
		}
		switch e {
		case ".js", ".jsx", ".mjs", ".cjs":
			stem := strings.TrimSuffix(p, e)
			for _, te := range []string{".ts", ".tsx"} {
				if i, ok := m.files[stem+te]; ok {
					return i, true
				}
			}
		}
		return 0, false
	}
	for _, e := range jsProbeExts {
		if i, ok := m.files[p+e]; ok {
			return i, true
		}
	}
	for _, e := range jsProbeExts {
		if i, ok := m.files[joinClean(p, "index"+e)]; ok {
			return i, true
		}
	}
	return 0, false
}

// configFor returns the nearest tsconfig/jsconfig at or above dir inside the
// root; tsconfig.json wins over jsconfig.json in the same directory.
func (m *jsModules) configFor(dir string) *tsConfig {
	if c, ok := m.cfgDirs[dir]; ok {
		return c
	}
	var found *tsConfig
	for _, name := range []string{"tsconfig.json", "jsconfig.json"} {
		if c, ok := m.cfgs[joinClean(dir, name)]; ok {
			found = c
			break
		}
	}
	if found == nil && dir != "" {
		parent := path.Dir(dir)
		if parent == "." || parent == "/" {
			parent = ""
		}
		found = m.configFor(parent)
	}
	m.cfgDirs[dir] = found
	return found
}

func isRelativeSpec(s string) bool {
	return s == "." || s == ".." || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../")
}

// resolve resolves spec as imported from the file at importer.
func (m *jsModules) resolve(importer, spec string) specResult {
	dir := path.Dir(importer)
	if dir == "." {
		dir = ""
	}
	key := dir + "\x00" + spec
	if r, ok := m.memo[key]; ok {
		return r
	}
	r := m.resolveUncached(dir, spec)
	m.memo[key] = r
	return r
}

func (m *jsModules) resolveUncached(dir, spec string) specResult {
	if spec == "" {
		return specResult{}
	}
	if isRelativeSpec(spec) {
		if i, ok := m.probe(joinClean(dir, spec)); ok {
			return specResult{kind: specFile, file: i}
		}
		return specResult{}
	}
	if strings.HasPrefix(spec, "/") {
		return specResult{}
	}
	if cfg := m.configFor(dir); cfg != nil {
		matched := false
		for _, p := range cfg.Paths {
			star, ok := p.match(spec)
			if !ok {
				continue
			}
			matched = true
			for _, t := range p.Targets {
				t = strings.Replace(t, "*", star, 1)
				if i, ok := m.probe(joinClean(cfg.BaseDir, t)); ok {
					return specResult{kind: specFile, file: i}
				}
			}
		}
		if cfg.HasBase {
			if i, ok := m.probe(joinClean(cfg.BaseDir, spec)); ok {
				return specResult{kind: specFile, file: i}
			}
		}
		if matched {
			return specResult{} // an alias that names no known file: not provably external
		}
	}
	for _, p := range m.pkgs {
		switch {
		case spec == p.name:
			main := p.main
			if main == "" {
				main = "index"
			}
			if i, ok := m.probe(joinClean(p.dir, main)); ok {
				return specResult{kind: specFile, file: i}
			}
			if i, ok := m.probe(joinClean(p.dir, "index")); ok {
				return specResult{kind: specFile, file: i}
			}
			return specResult{}
		case strings.HasPrefix(spec, p.name+"/"):
			return specResult{} // subpath of a workspace package: not resolved
		}
	}
	return specResult{kind: specExternal}
}
