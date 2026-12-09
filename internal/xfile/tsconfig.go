package xfile

import (
	"bytes"
	"encoding/json"
	"path"
	"sort"
	"strings"
)

// tsConfig is the subset of tsconfig.json / jsconfig.json the JS/TS resolver
// reads: compilerOptions.baseUrl and compilerOptions.paths.
type tsConfig struct {
	Dir     string // root-relative directory of the config file ("" = root)
	BaseDir string // directory the path targets resolve against
	Paths   []tsPath
	HasBase bool // baseUrl present: bare specifiers also resolve against it
}

type tsPath struct {
	Pattern string
	Targets []string
}

// parseTSConfig parses config bytes at root-relative path rel. A config that
// does not parse yields nil, which behaves as "no config".
func parseTSConfig(rel string, data []byte) *tsConfig {
	var raw struct {
		CompilerOptions struct {
			BaseURL string              `json:"baseUrl"`
			Paths   map[string][]string `json:"paths"`
		} `json:"compilerOptions"`
	}
	if err := json.Unmarshal(stripJSONC(data), &raw); err != nil {
		return nil
	}
	dir := path.Dir(rel)
	if dir == "." {
		dir = ""
	}
	cfg := &tsConfig{Dir: dir, BaseDir: dir}
	if b := raw.CompilerOptions.BaseURL; b != "" {
		cfg.HasBase = true
		cfg.BaseDir = joinClean(dir, b)
	}
	for p, ts := range raw.CompilerOptions.Paths {
		if strings.Count(p, "*") > 1 {
			continue
		}
		cfg.Paths = append(cfg.Paths, tsPath{Pattern: p, Targets: ts})
	}
	// Longest literal prefix first (the TypeScript rule), then lexicographic,
	// so iteration is deterministic whatever the map order was.
	sort.Slice(cfg.Paths, func(i, j int) bool {
		a, b := prefixLen(cfg.Paths[i].Pattern), prefixLen(cfg.Paths[j].Pattern)
		if a != b {
			return a > b
		}
		return cfg.Paths[i].Pattern < cfg.Paths[j].Pattern
	})
	return cfg
}

func prefixLen(p string) int {
	if i := strings.IndexByte(p, '*'); i >= 0 {
		return i
	}
	return len(p) + 1 // an exact pattern beats any wildcard
}

// match reports whether spec matches pattern and returns the text the `*`
// stood for ("" for an exact pattern).
func (p tsPath) match(spec string) (string, bool) {
	i := strings.IndexByte(p.Pattern, '*')
	if i < 0 {
		return "", spec == p.Pattern
	}
	pre, suf := p.Pattern[:i], p.Pattern[i+1:]
	if len(spec) < len(pre)+len(suf) || !strings.HasPrefix(spec, pre) || !strings.HasSuffix(spec, suf) {
		return "", false
	}
	return spec[len(pre) : len(spec)-len(suf)], true
}

// joinClean joins dir and rel with forward slashes. "" is the project root.
func joinClean(dir, rel string) string {
	p := path.Clean(path.Join(dir, rel))
	if p == "." {
		return ""
	}
	return p
}

// stripJSONC removes // and /* */ comments (outside strings) and trailing
// commas so the standard JSON decoder accepts tsconfig syntax.
func stripJSONC(in []byte) []byte {
	in = bytes.TrimPrefix(in, []byte{0xEF, 0xBB, 0xBF})
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '"':
			out = append(out, c)
			for i++; i < len(in); i++ {
				out = append(out, in[i])
				if in[i] == '\\' && i+1 < len(in) {
					i++
					out = append(out, in[i])
					continue
				}
				if in[i] == '"' {
					break
				}
			}
		case c == '/' && i+1 < len(in) && in[i+1] == '/':
			for i < len(in) && in[i] != '\n' {
				i++
			}
			if i < len(in) {
				out = append(out, '\n')
			}
		case c == '/' && i+1 < len(in) && in[i+1] == '*':
			i += 2
			for i+1 < len(in) && !(in[i] == '*' && in[i+1] == '/') {
				i++
			}
			i++
			out = append(out, ' ')
		default:
			out = append(out, c)
		}
	}
	// Trailing commas: a comma followed (past whitespace) by } or ].
	res := make([]byte, 0, len(out))
	inStr := false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if inStr {
			res = append(res, c)
			if c == '\\' && i+1 < len(out) {
				i++
				res = append(res, out[i])
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			res = append(res, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\n' || out[j] == '\r') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				continue
			}
		}
		res = append(res, c)
	}
	return res
}
