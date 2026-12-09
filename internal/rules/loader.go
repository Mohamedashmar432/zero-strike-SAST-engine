package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
)

// ruleYAML is the wire format that maps YAML fields to Rule fields.
type ruleYAML struct {
	ID            string    `yaml:"id"`
	Name          string    `yaml:"name"`
	Version       string    `yaml:"version"`
	Language      string    `yaml:"language"`
	Category      string    `yaml:"category"`
	Severity      string    `yaml:"severity"`
	Confidence    string    `yaml:"confidence"`
	Description   string    `yaml:"description"`
	Message       string    `yaml:"message"`
	Tags          []string  `yaml:"tags"`
	CWE           []string  `yaml:"cwe"`
	OWASP         []string  `yaml:"owasp"`
	References    []string  `yaml:"references"`
	Match         matchYAML `yaml:"match"`
	FixSuggestion string    `yaml:"fix_suggestion"`
	Rationale     string    `yaml:"rationale"`
	Lifecycle     string    `yaml:"lifecycle"`
	Tier          string    `yaml:"tier"`
	UnprovenTier  string    `yaml:"unproven_tier"`
	OncePerFile   bool      `yaml:"once_per_file"`
	// AggregateIdenticalCalls: see rules.Rule.
	AggregateIdenticalCalls bool `yaml:"aggregate_identical_calls"`
	// ReportAtDeclaration: see rules.Rule.
	ReportAtDeclaration bool `yaml:"report_at_declaration"`
	SkipContexts  []string  `yaml:"skip_contexts"`
	// Frameworks: see rules.Rule.
	Frameworks []string `yaml:"frameworks"`
	// SinkKind: see rules.Rule.
	SinkKind string `yaml:"sink_kind"`
}

type matchYAML struct {
	Kind          string       `yaml:"kind"`
	Callee        string       `yaml:"callee"`
	CalleeSuffix  bool         `yaml:"callee_suffix"`
	// CalleePattern at match level is a regex over the callee text. It is
	// converted into a leading callee_pattern filter (see convertMatch).
	CalleePattern string `yaml:"callee_pattern"`
	// AnyCallee declares that a call rule with no callee limit is deliberate.
	AnyCallee     bool         `yaml:"any_callee"`
	Identifier    string       `yaml:"identifier"`
	Literal       string       `yaml:"literal"`
	LHSIdentifier string       `yaml:"lhs_identifier"`
	RHSLiteral    string       `yaml:"rhs_literal"`
	Filters       []filterYAML `yaml:"filters"`
}

type kwargYAML struct {
	Name         string `yaml:"name"`
	NamePattern  string `yaml:"name_pattern"`
	ValuePattern string `yaml:"value_pattern"`
	ValueTainted bool   `yaml:"value_tainted"`
}

type loggedIdentifierYAML struct {
	Pattern         string `yaml:"pattern"`
	ExcludeSuffix   string `yaml:"exclude_suffix"`
	SanitizerCallee string `yaml:"sanitizer_callee"`
}

type argTextYAML struct {
	Index   int    `yaml:"index"`
	Pattern string `yaml:"pattern"`
}

type argKindYAML struct {
	Index int      `yaml:"index"`
	Kinds []string `yaml:"kinds"`
}

type filterYAML struct {
	Not                            *matchYAML            `yaml:"not"`
	ArgumentCount                  *int                  `yaml:"argument_count"`
	HasAttribute                   string                `yaml:"has_attribute"`
	TaintedArgument                bool                  `yaml:"tainted_argument"`
	TaintedArgumentIndex           *int                  `yaml:"tainted_argument_index"`
	TaintedArgumentMinIndex        *int                  `yaml:"tainted_argument_min_index"`
	TaintedRHS                     bool                  `yaml:"tainted_rhs"`
	Kwarg                          *kwargYAML            `yaml:"kwarg"`
	ArgumentIdentifierMatches      string                `yaml:"argument_identifier_matches"`
	ArgumentLiteralMatches         string                `yaml:"argument_literal_matches"`
	LoggedIdentifier               *loggedIdentifierYAML `yaml:"logged_identifier"`
	RequireRealSource              bool                  `yaml:"require_real_source"`
	HonorPathSanitizers            bool                  `yaml:"honor_path_sanitizers"`
	HonorSQLSanitizers             bool                  `yaml:"honor_sql_sanitizers"`
	ExcludeParamsSource            bool                  `yaml:"exclude_params_source"`
	ExcludeBareParameter           bool                  `yaml:"exclude_bare_parameter"`
	ExcludeWrappedBy               string                `yaml:"exclude_wrapped_by"`
	InsideCondition                string                `yaml:"inside_condition"`
	ArgumentHostFixed              *int                  `yaml:"argument_host_fixed"`
	ArgumentKindNotAt              *argKindYAML          `yaml:"argument_kind_not_at"`
	HasBareExcept                  bool                  `yaml:"has_bare_except"`
	CalleeMatches                  string                `yaml:"callee_matches"`
	DecoratorStackMatches          string                `yaml:"decorator_stack_matches"`
	EnclosingFunctionMatches       string                `yaml:"enclosing_function_matches"`
	ArgumentNotConstant            *int                  `yaml:"argument_not_constant"`
	ArgumentNotConstantSanitizer   string                `yaml:"argument_not_constant_sanitizer"`
	WrittenFileMatches             string                `yaml:"written_file_matches"`
	HasEmptyExceptHandler          bool                  `yaml:"has_empty_except_handler"`
	LiteralArgument                *litArgYAML           `yaml:"literal_argument"`
	LHSFlowsToCall                 string                `yaml:"lhs_flows_to_call"`
	ExceptHandler                  *exceptYAML           `yaml:"except_handler"`
	TryBodyCallsOnly               string                `yaml:"try_body_calls_only"`
	ContextIdentifierMatches       string                `yaml:"context_identifier_matches"`
	EnclosingFunctionCalls         string                `yaml:"enclosing_function_calls"`
	EnclosingFunctionMentions      string                `yaml:"enclosing_function_mentions"`
	DecoratedDefinitionMentions    string                `yaml:"decorated_definition_mentions"`
	ArgumentLiteralIndex           *int                  `yaml:"argument_literal_index"`
	AnyOf                          []filterYAML          `yaml:"any_of"`
	CalleePattern                  string                `yaml:"callee_pattern"`
	RecursiveMergeUnguarded        bool                  `yaml:"recursive_merge_unguarded"`
	CalleeCanonical                string                `yaml:"callee_canonical"`
	CalleeResolved                 bool                  `yaml:"callee_resolved"`
	ArgumentMatchesAt              *argTextYAML          `yaml:"argument_matches_at"`
	DynamicStringArgumentIndex     *int                  `yaml:"dynamic_string_argument_index"`
	ArgumentReferencesErrorBinding bool                  `yaml:"argument_references_error_binding"`
}

type litArgYAML struct {
	Index   int    `yaml:"index"`
	Pattern string `yaml:"pattern"`
}

type exceptYAML struct {
	Bare      *bool `yaml:"bare"`
	Empty     *bool `yaml:"empty"`
	Broad     *bool `yaml:"broad"`
	Commented *bool `yaml:"commented"`
}

type defaultLoader struct {
	fsys      fs.FS     // nil = OS filesystem
	validator Validator // shared validator instance (stateless, reused for all rules)
	opts      LoaderOptions
}

// LoaderOptions tunes rule decoding. The zero value is strict: an unknown key
// in a rule file is an error.
type LoaderOptions struct {
	// AllowUnknownFields makes an unknown key a warning instead of an error.
	AllowUnknownFields bool
	// Warnf receives one message per file with unknown keys (lenient mode only).
	Warnf func(string, ...any)
}

// NewLoaderWithOptions returns a Loader with explicit decoding options.
func NewLoaderWithOptions(fsys fs.FS, o LoaderOptions) Loader {
	return &defaultLoader{fsys: fsys, validator: NewValidator(), opts: o}
}

// NewLoader returns a Loader. Pass an fs.FS to read from it (e.g. EmbeddedFS);
// omit to read from the OS filesystem.
func NewLoader(fsys ...fs.FS) Loader {
	if len(fsys) > 0 && fsys[0] != nil {
		return &defaultLoader{fsys: fsys[0], validator: NewValidator()}
	}
	return &defaultLoader{validator: NewValidator()}
}

// Load parses a single YAML rule file and returns it as a one-element slice.
func (l *defaultLoader) Load(source string) ([]*Rule, error) {
	data, err := l.readFile(source)
	if err != nil {
		return nil, fmt.Errorf("loader: read %s: %w", source, err)
	}
	return l.parseYAML(source, data)
}

// LoadDir loads all *.yaml files from the given directory.
func (l *defaultLoader) LoadDir(dir string) ([]*Rule, error) {
	fsys, readDir := l.fsys, dir
	if fsys == nil {
		fsys = os.DirFS(dir)
		readDir = "."
	}

	entries, err := fs.ReadDir(fsys, readDir)
	if err != nil {
		return nil, fmt.Errorf("loader: readdir %s: %w", dir, err)
	}

	var all []*Rule
	var errs []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		filePath := path.Join(readDir, e.Name())
		data, err := fs.ReadFile(fsys, filePath)
		if err != nil {
			return nil, fmt.Errorf("loader: read %s: %w", filePath, err)
		}
		rules, err := l.parseYAML(filePath, data)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		all = append(all, rules...)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("loader: readdir %s: %d rule(s) failed validation:\n%s", dir, len(errs), strings.Join(errs, "\n"))
	}
	return all, nil
}

func (l *defaultLoader) readFile(source string) ([]byte, error) {
	if l.fsys != nil {
		return fs.ReadFile(l.fsys, source)
	}
	return os.ReadFile(source)
}

func (l *defaultLoader) parseYAML(source string, data []byte) ([]*Rule, error) {
	var ry ruleYAML
	if err := l.decode(source, data, &ry); err != nil {
		return nil, fmt.Errorf("loader: parse %s: %w", source, err)
	}
	rule := &Rule{
		ID:            ry.ID,
		Name:          ry.Name,
		Version:       ry.Version,
		Language:      core.Language(ry.Language),
		Category:      ry.Category,
		Severity:      core.Severity(ry.Severity),
		Confidence:    core.Confidence(ry.Confidence),
		Description:   ry.Description,
		Message:       ry.Message,
		Tags:          ry.Tags,
		CWE:           ry.CWE,
		OWASP:         ry.OWASP,
		References:    ry.References,
		FixSuggestion: ry.FixSuggestion,
		Rationale:     ry.Rationale,
		Lifecycle:     ry.Lifecycle,
		Tier:          core.Tier(ry.Tier),
		UnprovenTier:  core.Tier(ry.UnprovenTier),
		OncePerFile:   ry.OncePerFile,
		AggregateIdenticalCalls: ry.AggregateIdenticalCalls,
		ReportAtDeclaration:     ry.ReportAtDeclaration,
		SkipContexts:  ry.SkipContexts,
		Frameworks:    ry.Frameworks,
		SinkKind:      ry.SinkKind,
		Match:         convertMatch(ry.Match),
	}
	applySinkKind(&rule.Match, resolveSinkKind(ry.SinkKind, ry.CWE))

	if errs := l.validator.Validate(rule); len(errs) > 0 {
		return nil, fmt.Errorf("loader: parse %s: rule %s failed validation: %s", source, rule.ID, strings.Join(errs, "; "))
	}

	return []*Rule{rule}, nil
}

// decodeYAML decodes one document; an empty document is not an error.
func decodeYAML(data []byte, strict bool, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(strict)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// decode decodes strictly. In lenient mode a "field ... not found" error is
// reported once through Warnf and the file is decoded again without checking.
func (l *defaultLoader) decode(source string, data []byte, out any) error {
	err := decodeYAML(data, true, out)
	if err == nil || !l.opts.AllowUnknownFields || !strings.Contains(err.Error(), "not found in type") {
		return err
	}
	if l.opts.Warnf != nil {
		l.opts.Warnf("loader: %s: ignoring unknown rule field(s): %v", source, err)
	}
	*out.(*ruleYAML) = ruleYAML{}
	return decodeYAML(data, false, out)
}

// convertMatch converts a matchYAML into a MatchPattern, recursing through any
// nested filters. Shared by the top-level match and each filter's `not`
// sub-pattern so that a `not` carries its full match shape (including its own
// filters), not just kind/callee/identifier/literal.
func convertMatch(m matchYAML) MatchPattern {
	filters := convertFilters(m.Filters)
	if m.CalleePattern != "" {
		filters = append([]Filter{{CalleePattern: m.CalleePattern}}, filters...)
	}
	return MatchPattern{
		Kind:          m.Kind,
		Callee:        m.Callee,
		CalleeSuffix:  m.CalleeSuffix,
		AnyCallee:     m.AnyCallee,
		Identifier:    m.Identifier,
		Literal:       m.Literal,
		LHSIdentifier: m.LHSIdentifier,
		RHSLiteral:    m.RHSLiteral,
		Filters:       filters,
	}
}

func convertFilters(fyamls []filterYAML) []Filter {
	if len(fyamls) == 0 {
		return nil
	}
	out := make([]Filter, 0, len(fyamls))
	for _, f := range fyamls {
		filter := Filter{
			ArgumentCount:                  f.ArgumentCount,
			HasAttribute:                   f.HasAttribute,
			TaintedArgument:                f.TaintedArgument,
			TaintedArgumentIndex:           f.TaintedArgumentIndex,
			TaintedArgumentMinIndex:        f.TaintedArgumentMinIndex,
			TaintedRHS:                     f.TaintedRHS,
			ArgumentIdentifierMatches:      f.ArgumentIdentifierMatches,
			ArgumentLiteralMatches:         f.ArgumentLiteralMatches,
			RequireRealSource:              f.RequireRealSource,
			HonorPathSanitizers:            f.HonorPathSanitizers,
			HonorSQLSanitizers:             f.HonorSQLSanitizers,
			ExcludeParamsSource:            f.ExcludeParamsSource,
			ExcludeBareParameter:           f.ExcludeBareParameter,
			ExcludeWrappedBy:               f.ExcludeWrappedBy,
			InsideCondition:                f.InsideCondition,
			ArgumentHostFixed:              f.ArgumentHostFixed,
			ArgumentKindNotAt:              convertArgKind(f.ArgumentKindNotAt),
			HasBareExcept:                  f.HasBareExcept,
			HasEmptyExceptHandler:          f.HasEmptyExceptHandler,
			CalleeMatches:                  f.CalleeMatches,
			DecoratorStackMatches:          f.DecoratorStackMatches,
			EnclosingFunctionMatches:       f.EnclosingFunctionMatches,
			ArgumentNotConstant:            f.ArgumentNotConstant,
			ArgumentNotConstantSanitizer:   f.ArgumentNotConstantSanitizer,
			WrittenFileMatches:             f.WrittenFileMatches,
			LHSFlowsToCall:                 f.LHSFlowsToCall,
			TryBodyCallsOnly:               f.TryBodyCallsOnly,
			ContextIdentifierMatches:       f.ContextIdentifierMatches,
			EnclosingFunctionCalls:         f.EnclosingFunctionCalls,
			EnclosingFunctionMentions:      f.EnclosingFunctionMentions,
			DecoratedDefinitionMentions:    f.DecoratedDefinitionMentions,
			ArgumentLiteralIndex:           f.ArgumentLiteralIndex,
			CalleePattern:                  f.CalleePattern,
			RecursiveMergeUnguarded:        f.RecursiveMergeUnguarded,
			CalleeCanonical:                f.CalleeCanonical,
			CalleeResolved:                 f.CalleeResolved,
			DynamicStringArgumentIndex:     f.DynamicStringArgumentIndex,
			ArgumentReferencesErrorBinding: f.ArgumentReferencesErrorBinding,
		}
		if f.LoggedIdentifier != nil {
			filter.LoggedIdentifier = &LoggedIdentifierPattern{
				Pattern:         f.LoggedIdentifier.Pattern,
				ExcludeSuffix:   f.LoggedIdentifier.ExcludeSuffix,
				SanitizerCallee: f.LoggedIdentifier.SanitizerCallee,
			}
		}
		if f.LiteralArgument != nil {
			filter.LiteralArgument = &LiteralArgumentPattern{Index: f.LiteralArgument.Index, Pattern: f.LiteralArgument.Pattern}
		}
		if f.AnyOf != nil {
			// Keep an explicit "any_of: []" non-nil so the validator can
			// reject it; a nil AnyOf means the key was absent.
			filter.AnyOf = append([]Filter{}, convertFilters(f.AnyOf)...)
		}
		if f.ExceptHandler != nil {
			filter.ExceptHandler = &ExceptHandlerPattern{
				Bare:      f.ExceptHandler.Bare,
				Empty:     f.ExceptHandler.Empty,
				Broad:     f.ExceptHandler.Broad,
				Commented: f.ExceptHandler.Commented,
			}
		}
		if f.ArgumentMatchesAt != nil {
			filter.ArgumentMatchesAt = &ArgumentTextPattern{Index: f.ArgumentMatchesAt.Index, Pattern: f.ArgumentMatchesAt.Pattern}
		}
		if f.Kwarg != nil {
			filter.Kwarg = &KwargPattern{Name: f.Kwarg.Name, NamePattern: f.Kwarg.NamePattern, ValuePattern: f.Kwarg.ValuePattern, ValueTainted: f.Kwarg.ValueTainted}
		}
		if f.Not != nil {
			mp := convertMatch(*f.Not)
			filter.Not = &mp
		}
		out = append(out, filter)
	}
	return out
}

// convertArgKind maps the YAML form of argument_kind_not_at onto the rule
// struct. Returns nil for an absent key so the filter stays inactive.
func convertArgKind(y *argKindYAML) *ArgumentKindPattern {
	if y == nil {
		return nil
	}
	return &ArgumentKindPattern{Index: y.Index, Kinds: y.Kinds}
}

// cweSinkKind maps a CWE number to the sink kind inferred when a rule has no
// sink_kind of its own.
var cweSinkKind = map[string]string{
	"89": "sql", "78": "shell", "77": "shell", "22": "path", "73": "path",
	"79": "html", "601": "redirect", "94": "code", "95": "code", "90": "ldap",
	"643": "xpath", "943": "nosql", "117": "log", "918": "url",
	"502": "deserialization", "1336": "template",
}

// resolveSinkKind returns the explicit kind (lower-cased) or, when absent,
// the kind inferred from the first CWE. "" means no kind.
func resolveSinkKind(explicit string, cwes []string) string {
	if k := strings.ToLower(strings.TrimSpace(explicit)); k != "" {
		return k
	}
	if len(cwes) == 0 {
		return ""
	}
	num := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(cwes[0])), "CWE-")
	return cweSinkKind[num]
}

// applySinkKind copies kind onto every filter in m (recursively) that checks
// taint: TaintedArgument, TaintedRHS or Kwarg.
func applySinkKind(m *MatchPattern, kind string) {
	if kind == "" {
		return
	}
	for i := range m.Filters {
		f := &m.Filters[i]
		if f.TaintedArgument || f.TaintedRHS || f.Kwarg != nil {
			f.SinkKind = kind
		}
		if len(f.AnyOf) > 0 {
			sub := MatchPattern{Filters: f.AnyOf} // shares the backing array
			applySinkKind(&sub, kind)
		}
		if f.Not != nil {
			applySinkKind(f.Not, kind)
		}
	}
}

// HasTaintFilter reports whether the rule gates its match on taint
// (tainted_argument, tainted_rhs or kwarg), including inside any_of entries.
// A filter under not does not count: it proves absence, not flow.
func (r *Rule) HasTaintFilter() bool { return filtersHaveTaint(r.Match.Filters) }

func filtersHaveTaint(fs []Filter) bool {
	for _, f := range fs {
		if f.TaintedArgument || f.TaintedRHS || f.Kwarg != nil || filtersHaveTaint(f.AnyOf) {
			return true
		}
	}
	return false
}

func filtersRequireRealSource(fs []Filter) bool {
	for _, f := range fs {
		if f.RequireRealSource || filtersRequireRealSource(f.AnyOf) {
			return true
		}
	}
	return false
}
