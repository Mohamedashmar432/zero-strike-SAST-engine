package engine

// Options tunes engine behaviour. The zero value is the default (precision
// on) behaviour; Legacy restores pre-precision-phase-1 semantics.
type Options struct {
	// Legacy disables the precision refinements added after revision 12.
	Legacy bool
}
