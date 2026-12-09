package rules

import "reflect"

// AbsenceOnly reports whether a rule fires purely on the absence of something:
// it names no callee, identifier, literal, LHS or RHS pattern of its own, and
// every top-level filter is a bare Not. Such a rule describes a missing
// protection (a missing header, a missing option), which is hardening advice
// rather than an exploitable weakness, so it belongs in the hardening tier.
func AbsenceOnly(r *Rule) bool {
	m := r.Match
	if m.Callee != "" || m.Identifier != "" || m.Literal != "" ||
		m.LHSIdentifier != "" || m.RHSLiteral != "" {
		return false
	}
	if len(m.Filters) == 0 {
		return false
	}
	for _, f := range m.Filters {
		if f.Not == nil {
			return false
		}
		rest := f
		rest.Not = nil
		if !reflect.ValueOf(rest).IsZero() {
			return false
		}
	}
	return true
}
