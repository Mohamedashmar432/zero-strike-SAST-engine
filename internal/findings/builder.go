package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/engine"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
	"github.com/google/uuid"
)

// DependencyInput carries the fields needed to build a DependencyFinding.
type DependencyInput struct {
	Ecosystem        string
	Package          string
	InstalledVersion string
	VulnerableRange  string
	FixedVersion     string
	Manifest         string
	Direct           bool
}

// BuildFinding converts a MatchResult into a core.Finding with a stable cross-run Fingerprint.
//
// source is the raw file content the match was found in. It's needed because node.Text is only
// ever populated for tree-sitter leaf nodes (see IRNode.Text's doc comment) - every rule in this
// engine matches on a compound node (call, assignment, try, ...), so node.Text is empty for every
// real match and the source lines are the only way to recover a snippet.
func BuildFinding(result engine.MatchResult, mc *engine.MatchContext, source []byte) core.Finding {
	node := result.Node
	loc := node.Location
	if mc.File != nil && mc.File.IR != nil {
		loc.File = mc.File.IR.Path
	}

	enclosingSym := ""
	if mc.File != nil && mc.File.Symbols != nil {
		enclosingSym = enclosingSymbolName(loc, mc.File.Symbols)
	}

	snippet := node.Text
	if snippet == "" {
		snippet = sourceLines(source, loc.StartLine, loc.EndLine)
	}

	fp := computeFingerprint(result.Rule.ID, enclosingSym, snippet)

	var evidence []core.Evidence
	if snippet != "" {
		evidence = []core.Evidence{{Snippet: snippet, StartLine: loc.StartLine, EndLine: loc.EndLine}}
	}

	lang := core.LangUnknown
	if mc.File != nil && mc.File.IR != nil {
		lang = mc.File.IR.Language
	}

	var taintCtx *core.TaintContext
	if result.TaintedVar != "" {
		sink := result.Rule.Match.Callee
		if sink == "" {
			if lhs, ok := node.Attrs["lhs"].(string); ok {
				sink = lhs
			}
		}
		sourceExpr := ""
		var path []core.Location
		if mc.File != nil {
			sourceExpr = mc.File.TaintReasons[result.TaintedVar]
			path = mc.File.TaintPaths[result.TaintedVar]
		}
		taintCtx = &core.TaintContext{
			SourceVar:  result.TaintedVar,
			SourceExpr: sourceExpr,
			Sink:       sink,
			Path:       path,
		}
	}

	message := result.Rule.Message
	if result.Occurrences > 1 {
		message += fmt.Sprintf(" (%d identical calls in this file)", result.Occurrences)
	}

	// Evidence: data-flow only when a tainted identifier satisfied a taint-gated filter and its
	// taint is not purely parameter-seeded. Inline source expressions never enter the weak map.
	// Everything else is "matched". There is deliberately no "verified" level.
	evidenceLevel := core.EvidenceMatched
	if result.TaintedVar != "" && (mc.File == nil || !mc.File.WeakTaintVars[result.TaintedVar]) {
		evidenceLevel = core.EvidenceDataFlow
	}
	// A flow whose deciding taint crossed a file boundary (the engine only sets
	// CrossFile for strong taint) is reported as cross-file-flow; weak
	// cross-file taint stays "matched".
	if result.CrossFile && (result.TaintedVar == "" || (mc.File != nil && !mc.File.WeakTaintVars[result.TaintedVar])) {
		evidenceLevel = core.EvidenceCrossFile
	}

	f := core.Finding{
		ID:           uuid.New().String(),
		RuleID:       result.Rule.ID,
		RuleName:     result.Rule.Name,
		Category:     result.Rule.Category,
		Severity:     result.Rule.Severity,
		Confidence:   result.Rule.Confidence,
		Message:      message,
		Location:     loc,
		Language:     lang,
		Fingerprint:  fp,
		Evidence:     evidence,
		CWE:          result.Rule.CWE,
		OWASP:        result.Rule.OWASP,
		References:   result.Rule.References,
		Rationale:    result.Rule.Rationale,
		Description:  result.Rule.Description,
		Remediation:  result.Rule.FixSuggestion,
		Kind:         core.FindingKindSAST,
		TaintContext: taintCtx,
		Tier:         result.Rule.Tier,
	}
	core.SetEvidence(&f, evidenceLevel)

	// Proof label: flow when the evidence is a data-flow; unproven when the rule is
	// taint-gated but only matched; pattern when the rule has no taint filter.
	switch {
	case evidenceLevel == core.EvidenceDataFlow || evidenceLevel == core.EvidenceCrossFile:
		f.Metadata[core.ProofMetaKey] = core.ProofFlow
	case result.Rule.HasTaintFilter():
		f.Metadata[core.ProofMetaKey] = core.ProofUnproven
		if result.Rule.UnprovenTier != "" {
			f.Tier = result.Rule.UnprovenTier
			f.Metadata[core.TierReasonMetaKey] = core.TierReasonUnproven
		}
	default:
		f.Metadata[core.ProofMetaKey] = core.ProofPattern
	}
	return f
}

// BuildSecretFinding constructs a core.Finding for a detected secret.
// rawSecret is hashed immediately and never stored in the returned Finding.
// cwe is the detector's weakness (CWE-798 for credentials and tokens, CWE-321
// for key material); without it SARIF consumers and CWE-keyed policies see a
// secret finding as unclassified.
func BuildSecretFinding(
	detectorID, ruleID, ruleName, message, filePath string,
	line int,
	rawSecret []byte,
	entropy float64,
	severity core.Severity,
	cwe []string,
) core.Finding {
	// Fingerprint: sha256(detectorID + "|" + hex(sha256(rawSecret[:32])))[:16]
	cap := len(rawSecret)
	if cap > 32 {
		cap = 32
	}
	secretHash := sha256.Sum256(rawSecret[:cap])
	fp := sha256.Sum256([]byte(detectorID + "|" + hex.EncodeToString(secretHash[:])))
	fingerprint := hex.EncodeToString(fp[:])[:16]

	redacted := "****"
	if len(rawSecret) >= 4 {
		redacted = string(rawSecret[:4]) + "****"
	}

	return core.Finding{
		ID:          uuid.New().String(),
		RuleID:      ruleID,
		RuleName:    ruleName,
		Category:    "secret",
		Severity:    severity,
		Confidence:  core.ConfidenceHigh,
		Message:     message,
		Location:    core.Location{File: filePath, StartLine: line, EndLine: line},
		Language:    core.LangUnknown,
		Fingerprint: fingerprint,
		Kind:        core.FindingKindSecret,
		CWE:         cwe,
		Secret: &core.SecretFinding{
			DetectorID: detectorID,
			Entropy:    entropy,
			Redacted:   redacted,
		},
	}
}

// BuildDependencyFinding constructs a core.Finding for a vulnerable dependency.
func BuildDependencyFinding(
	ruleID, ruleName, message string,
	dep DependencyInput,
	advisoryIDs []string,
	severity core.Severity,
	confidence core.Confidence,
) core.Finding {
	primary := "none"
	if len(advisoryIDs) > 0 {
		primary = advisoryIDs[0]
	}
	fp := sha256.Sum256([]byte(dep.Ecosystem + "|" + dep.Package + "|" + primary))
	fingerprint := hex.EncodeToString(fp[:])[:16]

	return core.Finding{
		ID:          uuid.New().String(),
		RuleID:      ruleID,
		RuleName:    ruleName,
		Category:    "dependency",
		Severity:    severity,
		Confidence:  confidence,
		Message:     message,
		Location:    core.Location{File: dep.Manifest},
		Language:    core.LangUnknown,
		Fingerprint: fingerprint,
		Kind:        core.FindingKindSCA,
		Dependency: &core.DependencyFinding{
			Ecosystem:        dep.Ecosystem,
			Package:          dep.Package,
			InstalledVersion: dep.InstalledVersion,
			VulnerableRange:  dep.VulnerableRange,
			FixedVersion:     dep.FixedVersion,
			AdvisoryIDs:      advisoryIDs,
			Manifest:         dep.Manifest,
			Direct:           dep.Direct,
		},
	}
}

// ConfigInput carries the fields needed to build a ConfigFinding.
type ConfigInput struct {
	Framework  string
	ConfigFile string
	Key        string
	Value      string // matched text, for message/evidence only — never a credential, no redaction needed
}

// ConfigFingerprint is the stable identity of a config finding:
// sha256(ruleID|file|key)[:16]. Callers that know the scan root should pass a
// root-relative, forward-slash path so the result does not depend on where the
// tree happens to be checked out.
func ConfigFingerprint(ruleID, file, key string) string {
	fp := sha256.Sum256([]byte(ruleID + "|" + file + "|" + key))
	return hex.EncodeToString(fp[:])[:16]
}

// BuildConfigFinding constructs a core.Finding for a detected framework misconfiguration.
func BuildConfigFinding(
	ruleID, ruleName, message, category string,
	input ConfigInput,
	loc core.Location,
	severity core.Severity,
	confidence core.Confidence,
	cwe, owasp []string,
) core.Finding {
	fingerprint := ConfigFingerprint(ruleID, input.ConfigFile, input.Key)

	var evidence []core.Evidence
	if input.Value != "" {
		evidence = []core.Evidence{{Snippet: input.Value, StartLine: loc.StartLine, EndLine: loc.EndLine}}
	}

	return core.Finding{
		ID:          uuid.New().String(),
		RuleID:      ruleID,
		RuleName:    ruleName,
		Category:    category,
		Severity:    severity,
		Confidence:  confidence,
		Message:     message,
		Location:    loc,
		Language:    core.LangUnknown,
		Evidence:    evidence,
		CWE:         cwe,
		OWASP:       owasp,
		Fingerprint: fingerprint,
		Kind:        core.FindingKindConfig,
		Config: &core.ConfigFinding{
			Framework:  input.Framework,
			ConfigFile: input.ConfigFile,
			Key:        input.Key,
		},
	}
}

// computeFingerprint returns a 16-char hex fingerprint stable across line-number changes.
// Hash input: ruleID + "|" + enclosingSymbol + "|" + normalizedSnippet.
func computeFingerprint(ruleID, enclosingSym, snippet string) string {
	normalized := strings.Join(strings.Fields(strings.TrimSpace(snippet)), " ")
	h := sha256.Sum256([]byte(ruleID + "|" + enclosingSym + "|" + normalized))
	return hex.EncodeToString(h[:])[:16]
}

// sourceLines returns source[startLine:endLine] (1-indexed, inclusive) joined back with "\n", or
// "" if the range is invalid/out of bounds - a bad line range must degrade to no snippet, not panic.
func sourceLines(source []byte, startLine, endLine int) string {
	if len(source) == 0 || startLine < 1 || endLine < startLine {
		return ""
	}
	lines := strings.Split(string(source), "\n")
	if startLine > len(lines) {
		return ""
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	return strings.Join(lines[startLine-1:endLine], "\n")
}

func enclosingSymbolName(loc core.Location, syms symboltable.SymbolTable) string {
	for _, sym := range syms.AllSymbols() {
		if (sym.Kind == symboltable.SymbolFunction || sym.Kind == symboltable.SymbolClass) &&
			sym.Location.StartLine <= loc.StartLine && sym.Location.EndLine >= loc.StartLine {
			return sym.Name
		}
	}
	return ""
}
