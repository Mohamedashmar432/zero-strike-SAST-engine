package core

// Evidence labels say how a SAST finding was established. They describe what the engine
// observed, never that an exploit was confirmed: there is deliberately no "verified" level.
const (
	// EvidenceMatched means the rule's structural pattern matched; no real taint source is
	// proven upstream (this includes weak, parameter-seeded taint).
	EvidenceMatched = "matched"
	// EvidenceDataFlow means a tainted value from a real source (not only a function
	// parameter) reaches the sink within the analysed unit.
	EvidenceDataFlow = "data-flow"
	// EvidenceCrossFile means the flow crosses a file boundary.
	EvidenceCrossFile = "cross-file-flow"
)

// EvidenceMetaKey is the Finding.Metadata key carrying the evidence label.
const EvidenceMetaKey = "evidence"

// EvidenceRank orders evidence labels: "" and "matched" are 0, "data-flow" 1,
// "cross-file-flow" 2. An unrecognised label ranks 0.
func EvidenceRank(s string) int {
	switch s {
	case EvidenceDataFlow:
		return 1
	case EvidenceCrossFile:
		return 2
	default:
		return 0
	}
}

// SetEvidence merges the evidence label into f.Metadata, keeping every existing key.
func SetEvidence(f *Finding, level string) {
	if f.Metadata == nil {
		f.Metadata = make(map[string]string, 1)
	}
	f.Metadata[EvidenceMetaKey] = level
}
