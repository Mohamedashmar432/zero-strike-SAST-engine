package pipeline

import "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"

// ScanConfig holds all configuration for a single scan run.
type ScanConfig struct {
	RootPath              string
	Languages             []core.Language // empty = detect all
	OutputFormat          string          // "json" | "sarif" | "html"
	OutputFile            string          // "" = stdout
	RulesDir              string          // "" = use embedded rules
	ExtraRulesDir         string          // "" = none; extra rules loaded IN ADDITION to the active set
	WorkerCount           int             // 0 = runtime.NumCPU()
	EnableGraphs          bool
	NoCache               bool
	EnableSecrets         bool
	EnableSCA             bool
	EnableIOC             bool   // indicator-of-compromise scanner (ZS-IOC-*); the scan command sets it unless --no-ioc
	IOCFeed               string // optional organisation IOC feed file (ZS-IOC-007); requires EnableIOC
	SCAOnError            string // "warn" (default) | "fail"
	EnableFrameworkChecks bool
	AllowFile             string   // path to .zs-allow.yaml; "" = auto-discover from RootPath
	ExcludeDirs           []string // extra directory names to skip (merged with hardcoded defaults)

	// IncludeTests scans files classified as test/fixture material
	// (walker.RoleTest) instead of skipping them. Off by default: production
	// rule semantics do not hold in a test path, where an assertion or a
	// fixture credential is the point rather than a defect.
	IncludeTests bool

	// IncludeHardening keeps findings of the hardening and quality tiers (see
	// core.Tier) in the output. Off by default: those findings carry no
	// exploit path of their own. They are never dropped silently -- the
	// pipeline counts every excluded finding per rule in
	// ScanResult.TierExcluded / TierExcludedByRule.
	IncludeHardening bool

	// DisabledRules lists rule IDs dropped before validation. Test/benchmark
	// harness only: there is deliberately no CLI flag for it.
	DisabledRules []string

	// Precision selects the precision behaviour: "" (current) or "legacy"
	// (pre-precision semantics, used by the twin harness to prove that a
	// mechanism earns its place). Harness only, no CLI flag.
	Precision string

	// CrossFile is "" / "on" (default) or "off": project-wide cross-file
	// facts (Phase 2). "off" is the fallback; "--precision legacy" forces it off.
	CrossFile string
}
