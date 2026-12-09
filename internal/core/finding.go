package core

// Severity describes how critical a security finding is.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Confidence describes how certain the engine is about a finding.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// FindingKind discriminates between the three scanner modalities.
type FindingKind string

const (
	FindingKindSAST   FindingKind = "sast"
	FindingKindSecret FindingKind = "secret"
	FindingKindSCA    FindingKind = "sca"
	FindingKindConfig FindingKind = "config"
	// FindingKindIOC marks an indicator of compromise: signs that malicious
	// code is already present (install-time downloaders, web shells, miners),
	// as opposed to a weakness a developer wrote by mistake. Emitted only with
	// --enable-ioc.
	FindingKindIOC FindingKind = "ioc"
)

// Tier separates exploitable security weaknesses from hardening advice and
// code-quality notes. Only the security tier is part of default scan output;
// the other two are excluded unless the scan opts in (--include-hardening),
// and every excluded finding is still counted in the report's
// Stats.TierExcluded / Stats.TierExcludedByRule so nothing is hidden
// silently.
type Tier string

const (
	// TierSecurity is the default: a finding that can indicate a reachable,
	// exploitable weakness. The empty Tier means the same thing.
	TierSecurity Tier = "security"
	// TierHardening is defence-in-depth advice with no exploit path of its
	// own: a missing SRI hash, an unpinned first-party CI action, a missing
	// security-headers middleware.
	TierHardening Tier = "hardening"
	// TierQuality is a code-quality weakness (bare except:, catch-all
	// handlers) that is worth fixing but is not a vulnerability by itself.
	TierQuality Tier = "quality"
)

// Proof labels (Finding.Metadata["proof"]) say what backs a SAST finding.
const (
	// ProofMetaKey is the Finding.Metadata key carrying the proof label.
	ProofMetaKey = "proof"
	// ProofFlow: a tainted value from a real source reaches the sink.
	ProofFlow = "flow"
	// ProofUnproven: the rule is taint-gated but only the structural match held.
	ProofUnproven = "unproven"
	// ProofPattern: the rule has no taint filter; the pattern is the whole claim.
	ProofPattern = "pattern"
	// TierReasonMetaKey records why the engine moved a finding off its rule's tier.
	TierReasonMetaKey = "tier_reason"
	// TierReasonUnproven: the rule's unproven_tier applied.
	TierReasonUnproven = "unproven"
)

// IsDefault reports whether findings of this tier belong in default output.
func (t Tier) IsDefault() bool { return t == "" || t == TierSecurity }

// IsValid reports whether t is a recognised tier ("" counts as security).
func (t Tier) IsValid() bool {
	switch t {
	case "", TierSecurity, TierHardening, TierQuality:
		return true
	}
	return false
}

// SecretFinding carries metadata for a detected secret.
type SecretFinding struct {
	DetectorID string
	Entropy    float64
	Redacted   string // first 4 chars + "****" — display only, never fingerprinted
}

// DependencyFinding carries metadata for a vulnerable dependency.
type DependencyFinding struct {
	Ecosystem        string
	Package          string
	InstalledVersion string
	VulnerableRange  string
	FixedVersion     string   // "" if no fix published
	AdvisoryIDs      []string // CVE-…, GHSA-…, PYSEC-…, OSV-…
	Manifest         string   // path to the lock file
	Direct           bool
}

// ConfigFinding carries metadata for a detected framework misconfiguration.
type ConfigFinding struct {
	Framework  string // "django" | "express" | "cors" | "laravel"
	ConfigFile string
	Key        string
}

// Evidence is a code snippet associated with a finding.
type Evidence struct {
	Snippet   string
	StartLine int
	EndLine   int
}

// TaintContext describes the tainted-data flow that produced a finding,
// when the finding depended on taint tracking (see internal/analyzer/taint).
type TaintContext struct {
	SourceVar  string // tainted identifier referenced at the sink, e.g. "q"
	SourceExpr string // the RHS/expression snippet that introduced the taint, e.g. "request.args.get('q')"
	Sink       string // sink callee or LHS attribute, e.g. "os.system" or "innerHTML"
	// Path holds the source-to-sink location chain for SourceVar, in order,
	// when derived from graph-based reaching-definitions analysis (--enable-graphs).
	// Nil when graphs are disabled or unavailable for the file's language.
	Path []Location
}

// Finding represents a single security issue detected in source code.
type Finding struct {
	ID           string
	RuleID       string
	RuleName     string
	Category     string
	Severity     Severity
	Confidence   Confidence
	Message      string
	Location     Location
	Language     Language
	Evidence     []Evidence
	CWE          []string
	OWASP        []string
	References   []string
	Metadata     map[string]string
	Fingerprint  string // stable cross-run identity: hash(ruleID + enclosingSymbol + normalizedSnippet)
	Kind         FindingKind
	Secret       *SecretFinding     // non-nil iff Kind == FindingKindSecret
	Dependency   *DependencyFinding // non-nil iff Kind == FindingKindSCA
	Config       *ConfigFinding     // non-nil iff Kind == FindingKindConfig
	Rationale    string             // reviewer-facing "why this is risky" explanation, from rule YAML
	Description  string             // what the rule detects and its known limits, from rule YAML description
	Remediation  string             // concrete fix guidance, from the rule's FixSuggestion (populated by internal/findings.BuildFinding)
	TaintContext *TaintContext      // non-nil iff the finding depended on tainted-data tracking
	// Tier is the output tier (see Tier). Empty means security. Findings of
	// any other tier are dropped from default output by the pipeline and
	// counted instead.
	Tier Tier `json:"Tier,omitempty"`
}
