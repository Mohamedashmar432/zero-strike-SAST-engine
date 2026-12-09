// Package twin is the vulnerable/safe twin-case harness: each case is a pair
// of directories scanned by the real pipeline, and four assertions decide
// whether the scanner separates the two. Evaluate is pure so every assertion
// can be unit-tested with synthetic findings.
package twin

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// KnownGap documents a case the scanner is expected to fail today.
type KnownGap struct {
	Reason string `yaml:"reason"`
	Ticket string `yaml:"ticket"`
}

// Case is one twin pair loaded from case.yaml.
type Case struct {
	ID                string    `yaml:"id"`
	Rules             []string  `yaml:"rules"`
	CWEs              []string  `yaml:"cwes"`
	Mechanism         string    `yaml:"mechanism"`
	RequiresMechanism *bool     `yaml:"requires_mechanism"`
	KnownGap          *KnownGap `yaml:"known_gap"`
	Dir               string    `yaml:"-"`
}

// NeedsMechanism reports whether assertion 4 applies (default true).
func (c Case) NeedsMechanism() bool { return c.RequiresMechanism == nil || *c.RequiresMechanism }

// Marker is a `zs-expect:` annotation on a sink line of vulnerable/.
type Marker struct {
	File   string // relative to the side dir, forward slashes
	Line   int
	CWE    string
	RuleID string // "" when not pinned
}

// ScanOptions selects how a directory is scanned. CrossFile is "on" or "off"
// (the harness itself treats "" as off; the pipeline default is on); Precision is "" or "legacy".
type ScanOptions struct {
	Disabled  []string
	Precision string
	CrossFile string
}

// ScanFunc scans dir with the given options.
type ScanFunc func(dir string, o ScanOptions) ([]core.Finding, error)

// Outcome is the result of evaluating one case.
type Outcome struct {
	MarkersTotal     int
	MarkersHit       int
	UnmarkedVulnHits int
	SafeHits         int
	MechanismProven  bool
	XFile            bool // the case's mechanism is xfile
	Pass             bool
	Reasons          []string
}

var markerRe = regexp.MustCompile(`zs-expect:\s*(CWE-\d+)(?:\s+(ZS-[A-Z]+-\d+))?`)

// LoadCases finds every case.yaml under root, skipping the external/ suites.
func LoadCases(root string) ([]Case, error) {
	var cases []Case
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "external" && filepath.Dir(path) == filepath.Clean(root) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "case.yaml" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var c Case
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(&c); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		abs, err := filepath.Abs(filepath.Dir(path))
		if err != nil {
			return err
		}
		c.Dir = abs
		if c.ID == "" {
			c.ID = filepath.Base(c.Dir)
		}
		if c.Mechanism == "" {
			return fmt.Errorf("%s: mechanism is required", path)
		}
		cases = append(cases, c)
		return nil
	})
	sort.Slice(cases, func(i, j int) bool { return cases[i].Dir < cases[j].Dir })
	return cases, err
}

// Markers scans every file under sideDir for zs-expect comments.
func Markers(sideDir string) ([]Marker, error) {
	var out []Marker
	err := filepath.WalkDir(sideDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != sideDir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		rel, _ := filepath.Rel(sideDir, path)
		rel = filepath.ToSlash(rel)
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for n := 1; sc.Scan(); n++ {
			if m := markerRe.FindStringSubmatch(sc.Text()); m != nil {
				out = append(out, Marker{File: rel, Line: n, CWE: m[1], RuleID: m[2]})
			}
		}
		return sc.Err()
	})
	return out, err
}

// relFile normalises a finding path to a forward-slash path relative to dir.
func relFile(file, dir string) string {
	f := strings.ReplaceAll(file, "\\", "/")
	d := strings.TrimRight(strings.ReplaceAll(dir, "\\", "/"), "/")
	if d != "" && strings.HasPrefix(f, d+"/") {
		f = f[len(d)+1:]
	}
	return strings.TrimPrefix(f, "./")
}

func hasCWE(f core.Finding, cwe string) bool {
	for _, c := range f.CWE {
		if strings.Contains(c, cwe) {
			return true
		}
	}
	return false
}

func hasAnyCWE(f core.Finding, cwes []string) bool {
	for _, c := range cwes {
		if hasCWE(f, c) {
			return true
		}
	}
	return false
}

// wantedCWEs is the case's cwes, defaulting to the marker CWEs.
func wantedCWEs(c Case, markers []Marker) []string {
	if len(c.CWEs) > 0 {
		return c.CWEs
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range markers {
		if !seen[m.CWE] {
			seen[m.CWE] = true
			out = append(out, m.CWE)
		}
	}
	return out
}

func markerHit(m Marker, fs []core.Finding, dir string) bool {
	for _, f := range fs {
		if relFile(f.Location.File, dir) == m.File && f.Location.StartLine == m.Line && hasCWE(f, m.CWE) &&
			(m.RuleID == "" || f.RuleID == m.RuleID) {
			return true
		}
	}
	return false
}

// Evaluate applies the four assertions. vuln and safe are findings of the
// plain scans; mech is the mechanism rescan (vulnerable/ with rules disabled
// for mechanism "rule", safe/ in legacy precision otherwise); it is ignored
// when requires_mechanism is false.
func Evaluate(c Case, markers []Marker, vuln, safe, mech []core.Finding, vulnDir, safeDir string) Outcome {
	return EvaluateX(c, markers, vuln, safe, mech, nil, vulnDir, safeDir)
}

// EvaluateX is Evaluate plus xvuln, the vulnerable/ rescan with cross-file
// off, used only by mechanism "xfile". For xfile, mech is the safe/ rescan
// with cross-file off. The mechanism is proven when vulnerable/ with
// cross-file off misses at least one marker, or safe/ with cross-file off has
// at least one wanted-CWE finding.
func EvaluateX(c Case, markers []Marker, vuln, safe, mech, xvuln []core.Finding, vulnDir, safeDir string) Outcome {
	var o Outcome
	o.XFile = c.Mechanism == "xfile"
	var reasons []string
	o.MarkersTotal = len(markers)
	wanted := wantedCWEs(c, markers)

	// 1. every marker is hit.
	for _, m := range markers {
		if markerHit(m, vuln, vulnDir) {
			o.MarkersHit++
		} else {
			reasons = append(reasons, fmt.Sprintf("marker missed: %s:%d %s %s", m.File, m.Line, m.CWE, m.RuleID))
		}
	}
	if len(markers) == 0 {
		reasons = append(reasons, "vulnerable/ has no zs-expect marker")
	}

	// 2. no wanted-CWE finding on an unmarked line of vulnerable/.
	marked := map[string]bool{}
	for _, m := range markers {
		marked[fmt.Sprintf("%s:%d", m.File, m.Line)] = true
	}
	for _, f := range vuln {
		if !hasAnyCWE(f, wanted) {
			continue
		}
		key := fmt.Sprintf("%s:%d", relFile(f.Location.File, vulnDir), f.Location.StartLine)
		if !marked[key] {
			o.UnmarkedVulnHits++
			reasons = append(reasons, fmt.Sprintf("unmarked finding in vulnerable/: %s %s", key, f.RuleID))
		}
	}

	// 3. safe/ has no wanted-CWE finding.
	for _, f := range safe {
		if hasAnyCWE(f, wanted) {
			o.SafeHits++
			reasons = append(reasons, fmt.Sprintf("safe/ false alarm: %s:%d %s",
				relFile(f.Location.File, safeDir), f.Location.StartLine, f.RuleID))
		}
	}

	// 4. the mechanism earns its place.
	switch {
	case !c.NeedsMechanism():
		o.MechanismProven = true
	case c.Mechanism == "rule":
		for _, m := range markers {
			if !markerHit(m, mech, vulnDir) {
				o.MechanismProven = true
				break
			}
		}
		if !o.MechanismProven {
			reasons = append(reasons, "mechanism rule not proven: all markers still hit with the rules disabled")
		}
	case c.Mechanism == "xfile":
		for _, m := range markers {
			if !markerHit(m, xvuln, vulnDir) {
				o.MechanismProven = true
				break
			}
		}
		if !o.MechanismProven {
			for _, f := range mech {
				if hasAnyCWE(f, wanted) {
					o.MechanismProven = true
					break
				}
			}
		}
		if !o.MechanismProven {
			reasons = append(reasons, "mechanism xfile not proven: with cross-file off, vulnerable/ still hits every marker and safe/ has no wanted-CWE finding")
		}
	default:
		for _, f := range mech {
			if hasAnyCWE(f, wanted) {
				o.MechanismProven = true
				break
			}
		}
		if !o.MechanismProven {
			reasons = append(reasons, fmt.Sprintf("mechanism %s not proven: legacy precision shows no wanted-CWE finding in safe/", c.Mechanism))
		}
	}

	failed := len(reasons) > 0
	if c.KnownGap != nil {
		if failed {
			o.Pass = true
			o.Reasons = append([]string{"known gap (" + c.KnownGap.Reason + ") still failing"}, reasons...)
		} else {
			o.Pass = false
			o.Reasons = []string{"known gap fixed: remove known_gap and promote"}
		}
		return o
	}
	o.Pass = !failed
	o.Reasons = reasons
	return o
}

// Run loads a case's sides, performs the scans via scan and evaluates it.
// Every primary scan runs with cross-file on.
func Run(c Case, scan ScanFunc) (Outcome, error) {
	vulnDir := filepath.Join(c.Dir, "vulnerable")
	safeDir := filepath.Join(c.Dir, "safe")
	markers, err := Markers(vulnDir)
	if err != nil {
		return Outcome{}, err
	}
	on := ScanOptions{CrossFile: "on"}
	vuln, err := scan(vulnDir, on)
	if err != nil {
		return Outcome{}, err
	}
	safe, err := scan(safeDir, on)
	if err != nil {
		return Outcome{}, err
	}
	var mech, xvuln []core.Finding
	if c.NeedsMechanism() {
		switch c.Mechanism {
		case "rule":
			mech, err = scan(vulnDir, ScanOptions{Disabled: c.Rules, CrossFile: "on"})
		case "xfile":
			off := ScanOptions{CrossFile: "off"}
			if xvuln, err = scan(vulnDir, off); err == nil {
				mech, err = scan(safeDir, off)
			}
		default:
			mech, err = scan(safeDir, ScanOptions{Precision: "legacy", CrossFile: "on"})
		}
		if err != nil {
			return Outcome{}, err
		}
	}
	return EvaluateX(c, markers, vuln, safe, mech, xvuln, vulnDir, safeDir), nil
}
