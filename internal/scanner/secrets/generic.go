package secrets

// IsGenericRule reports whether ruleID belongs to a detector that matches by
// surrounding syntax (a name like password= or api_key=) rather than by a
// provider's key format. Callers use it to treat name-only hits more softly
// than provider-format keys.
func IsGenericRule(ruleID string) bool {
	for _, d := range detectors {
		if d.ruleID == ruleID {
			return d.generic
		}
	}
	return false
}
