package rules

import "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"

// KwargPattern matches a call's keyword argument by name and value. Name and
// NamePattern are both optional (an empty one imposes no constraint); when both
// are empty the pattern matches on value alone, which — combined with an empty
// ValuePattern that matches anything — lets a rule select an argument purely by
// a name regex (e.g. NamePattern "^on[a-z]+$" for inline HTML event handlers).
type KwargPattern struct {
	Name         string // exact keyword argument name, e.g. "debug" ("" = any)
	NamePattern  string // regex against the argument name, e.g. "^on[a-z]+$" ("" = any)
	ValuePattern string // regex against the argument's value text, e.g. "^True$" ("" = any)
	// ValueTainted additionally requires the argument's value to carry taint
	// as a whole object (JS/TS): a tainted identifier, member or call, or an
	// object literal that spreads a tainted value ({...req.body}). A tainted
	// value nested under some other key does not count; that is what makes
	// this a mass-assignment test rather than "anything tainted somewhere".
	ValueTainted bool
}

// LoggedIdentifierPattern configures Filter.LoggedIdentifier. All three are
// regular expressions; ExcludeSuffix and SanitizerCallee may be empty.
type LoggedIdentifierPattern struct {
	Pattern         string
	ExcludeSuffix   string
	SanitizerCallee string
}

// Filter is a typed constraint on a match pattern.
// ArgumentKindPattern names one positional argument and a set of IR node
// kinds. A negative Index counts from the end, matching argumentAt.
type ArgumentKindPattern struct {
	Index int
	Kinds []string
}

// LiteralArgumentPattern requires the positional argument at Index (0-based,
// negative counts from the end) to BE a literal -- the argument node itself,
// not something inside it -- whose text matches Pattern.
type LiteralArgumentPattern struct {
	Index   int
	Pattern string
}

// ArgumentTextPattern names one positional argument and a regex matched
// against that argument's own expression text (see engine.exprText): a
// literal's unquoted value, an identifier's name, or a dotted member chain
// such as req.body. A negative Index counts from the end.
type ArgumentTextPattern struct {
	Index   int
	Pattern string
}

type Filter struct {
	Not           *MatchPattern
	ArgumentCount *int
	HasAttribute  string
	// TaintedArgument requires at least one of the call's argument identifiers
	// to be present in the file's tainted-variable set (see internal/analyzer/taint).
	TaintedArgument bool
	// TaintedArgumentIndex narrows TaintedArgument to a single positional
	// argument (0-based, excluding the callee). Without it "any argument,
	// anywhere in its subtree" is the only option, which is wrong for any sink
	// where exactly one position is dangerous.
	//
	// The format-string family is the motivating case: string.Format,
	// fmt.Sprintf, String.format, util.format and sprintf are vulnerable when
	// the *format string* is attacker-controlled, not when a substituted value
	// is. Matching any argument makes them fire on the entirely safe
	// logger.info("User: %s", name) idiom — a known imprecision that got worse
	// once function parameters became taint sources. Set this to 0 to mean
	// "only the format string".
	TaintedArgumentIndex *int
	// TaintedArgumentMinIndex narrows TaintedArgument to arguments at this
	// position and after, for sinks whose leading arguments are plumbing
	// rather than data. fmt.Fprintf(w, format, args...) writes the format and
	// every substituted value, so no single TaintedArgumentIndex covers it,
	// but argument 0 is the io.Writer — and because every function parameter
	// is seeded tainted, the unnarrowed rule reported the writer itself and
	// fired on fmt.Fprintf(w, "<h1>OK</h1>"). Ignored when
	// TaintedArgumentIndex is set.
	TaintedArgumentMinIndex *int
	// TaintedRHS requires an assignment node's right-hand-side subtree to contain
	// an identifier present in the file's tainted-variable set. Use for
	// assignment-based sinks (e.g. element.innerHTML = ...) where TaintedArgument
	// (call-argument-only) doesn't apply.
	TaintedRHS bool
	// Kwarg requires a keyword argument matching the KwargPattern (by exact name,
	// name regex, and/or value regex) to appear anywhere in the call's argument
	// list, e.g. debug=True, or any inline HTML on* handler attribute.
	Kwarg *KwargPattern
	// ArgumentIdentifierMatches requires at least one identifier anywhere in the call's
	// argument list to match this regex, e.g. a variable named "password" passed to print().
	ArgumentIdentifierMatches string
	// LoggedIdentifier is the precise form of ArgumentIdentifierMatches for
	// "is a sensitive value being logged". ArgumentIdentifierMatches accepts
	// any identifier anywhere in the argument subtree, so it also fires on
	// keyword-argument *names* (secret_name=...), on metadata identifiers
	// (config.api_key_secret_name) and on values already passed through a
	// sanitizer. This filter walks the argument subtrees value-side only:
	// keyword-argument name nodes are skipped, a call whose callee matches
	// SanitizerCallee is not descended into, and each identifier must match
	// Pattern and must not match ExcludeSuffix. It is evaluated per
	// identifier, never per call, so a sensitive value logged next to a
	// metadata field still matches.
	LoggedIdentifier *LoggedIdentifierPattern
	// ArgumentLiteralMatches requires at least one literal anywhere in the call's
	// argument list to match this regex, e.g. "MD5" passed to MessageDigest.getInstance().
	ArgumentLiteralMatches string
	// HasBareExcept requires a try_statement node to contain at least one bare
	// "except:" clause (see ir.ExceptHandler.IsBare).
	// ArgumentKindNotAt suppresses the match when the argument at Index is
	// itself one of the named IR node kinds. The check is on that argument's
	// own kind only, never its descendants.
	//
	// It exists because a sink rule can otherwise flag the very pattern it
	// recommends: setTimeout's message says "pass a function, not a string",
	// and the rule fired on arrow functions. Expressed negatively rather than
	// as an allowlist of permitted kinds because a bare identifier holding a
	// string is a legitimate hit, and enumerating every safe kind would
	// exclude it.
	ArgumentKindNotAt *ArgumentKindPattern

	// RequireRealSource restricts the TaintedArgument/TaintedRHS check to
	// taint with a matched source pattern behind it, rejecting taint that
	// exists only because every function parameter is seeded untrusted (see
	// internal/analyzer/taint.Result.Weak).
	//
	// Set it on sinks whose argument is routinely an ordinary parameter --
	// setTimeout, fetch, RegExp, urlopen. Leave it off where parameter taint
	// is the whole point, such as SQL and command injection, or recall drops.
	RequireRealSource bool

	// HonorPathSanitizers makes the TaintedArgument check treat a variable
	// cleaned for file paths (path.basename, a random-name generator) as not
	// tainted, and skip an argument wrapped inline in such a call. It applies
	// to file-path sinks only: those sanitizers do not clear HTML or SQL
	// taint, which is why this is a filter option and not part of the global
	// sanitizer list (see internal/analyzer/taint.Result.PathSafe).
	HonorPathSanitizers bool

	// HonorSQLSanitizers makes the TaintedArgument check treat a variable that
	// went through a SQL-class neutralizer (a numeric cast, a hash, or a string
	// escape used only inside quotes) as not tainted. SQL-only: those do not
	// clear HTML taint (see internal/analyzer/taint.Result.SQLSafe).
	HonorSQLSanitizers bool

	// SinkKind names the kind of sink this filter's tainted argument/RHS feeds
	// (sql, shell, path, html, url, code, ldap, xpath, nosql, log, redirect,
	// template, deserialization, header), copied from the rule's sink_kind or
	// inferred from its first CWE. A sanitizer clears taint only for the kinds
	// it covers (see internal/analyzer/taint catalogue). "none" or empty means
	// no kind. Set only on filters with TaintedArgument, TaintedRHS or Kwarg.
	SinkKind string

	// ExcludeParamsSource makes the TaintedArgument check ignore taint whose
	// only source is Express req.params, which is always a string and so
	// cannot carry a NoSQL operator object. For operator-injection rules;
	// req.body and req.query (the qs parser builds objects) still count.
	ExcludeParamsSource bool

	// ExcludeBareParameter makes the TaintedArgument check ignore an argument
	// that is, by itself, a parameter of the enclosing function which that
	// function never reassigns. Parameter seeding (see taint.Result.Weak)
	// marks it tainted, but with nothing built from it inside the function
	// there is no injected string to point at: `def run(sql): cur.execute(sql)`
	// is a wrapper whose callers decide, while `q = "..." % name; execute(q)`
	// and `exec("ping " + host)` still fire. Set it on injection sinks that
	// are routinely wrapped, where RequireRealSource would also drop the
	// handler-extracts, helper-builds split that parameter seeding exists for.
	ExcludeBareParameter bool

	// ExcludeWrappedBy is a regular expression over callee text. The
	// TaintedArgument check ignores a tainted value that sits inside a call
	// whose callee matches, between the value and the sink:
	// escapeshellarg($x) for a shell sink, storage_path('docs/' . $x) for a
	// URL-fetch sink (the result is a local path, never a URL). Unlike
	// HonorPathSanitizers, the callee list is the rule's own, so a rule names
	// exactly the wrappers that neutralize its sink class and no other.
	ExcludeWrappedBy string

	// InsideCondition is a regular expression over identifier and literal text.
	// The filter passes when the node sits inside an if statement whose
	// condition (not its body) mentions a match, as in
	// if (app.Environment.IsDevelopment()) { app.UseDeveloperExceptionPage(); }.
	// Rules negate it with not: to report only the unguarded call.
	InsideCondition string

	// CalleeMatches requires a call's callee text to match this regex. It is
	// tested against both the callee as written and, for Python, its
	// import-canonicalized form (md5 -> hashlib.md5), so one rule can cover a
	// family of callees (hashlib.md5|sha1|sha256) that would otherwise need
	// one rule file per exact callee.
	CalleeMatches string
	// DecoratorStackMatches requires one decorator on the same definition to
	// match this regex. On a decorator node it reads the decorator's own
	// stack ("decorator_stack"); on a function/class node its "decorators".
	// Used negatively to skip csrf_exempt views that also carry require_GET.
	DecoratorStackMatches string
	// EnclosingFunctionMatches requires the nearest enclosing function's name
	// to match this regex, e.g. a random-module call inside generate_token().
	EnclosingFunctionMatches string
	// ArgumentNotConstant suppresses the match when the positional argument
	// at this index is a compile-time constant. In every language a literal
	// with no interpolated expression is constant (a template literal with a
	// ${} substitution is not). Python additionally folds paths: __file__,
	// and os.path.join/dirname/abspath, pathlib.Path and "/" joins built only
	// from constants, followed through local variables whose every
	// assignment is itself constant.
	ArgumentNotConstant *int
	// ArgumentNotConstantSanitizer extends ArgumentNotConstant: a regex over
	// callee text; a call it matches inside the argument (or inside a local
	// the argument is built from) counts as a constant fragment, so a path
	// assembled around a project sanitiser such as _sanitize_username() is not
	// reported. Python only; ignored under --precision=legacy.
	ArgumentNotConstantSanitizer string
	// ArgumentHostFixed suppresses the match when the argument at this index
	// is a URL whose scheme and host cannot be influenced: a literal that
	// opens with scheme://host/, a same-origin path starting with a single
	// "/", or a leading operand that is configuration (process.env, this.x,
	// a module constant, a same-file variable built from one of those). Only
	// the tail varies, which is a path or query on a fixed service, not a
	// request to an attacker-chosen host. For SSRF sinks.
	ArgumentHostFixed *int
	// WrittenFileMatches requires a file-write call (f.write(x),
	// Path(p).write_text(x)) to write to a handle whose path matches this
	// regex. The path is resolved from the receiver: an open(path, mode) /
	// Path(path) call, directly or through a local variable or `with ... as`
	// binding. Unknown path segments render as "*", so
	// os.path.join(BASE, f"templates/{id}.html") reads as "*/templates/*.html".
	// A handle opened read-only never matches.
	WrittenFileMatches string

	// LiteralArgument requires the argument at a position to be a literal
	// matching a regex: a hardcoded key passed straight to jwt.encode or
	// createHmac. Unlike ArgumentLiteralMatches it is positional and does not
	// look inside the argument, so jwt.encode({'role': 'admin'}, key) does not
	// match on the payload's literals.
	LiteralArgument *LiteralArgumentPattern

	// LHSFlowsToCall requires the assignment's target variable to be passed,
	// within the same function (or the file, for a top-level assignment), as
	// an argument to a call whose callee chain matches this regex. The chain
	// includes calls in the receiver, so createHash('sha256').update(secret)
	// counts as reaching createHash. It separates a hardcoded value that is
	// key material (it feeds a cipher, HMAC or JWT signer: CWE-321) from one
	// that is a credential (CWE-798).
	LHSFlowsToCall string

	HasBareExcept bool

	// CalleePattern is a regex matched against the call's callee text as the
	// engine renders it. For JavaScript/TypeScript that rendering keeps every
	// receiver: this.http.get, res.status().send, new RegExp().exec. It lets
	// one rule cover a family of receivers/methods that a single exact or
	// suffix callee cannot (res.send / res.status(500).json / NextResponse.json).
	CalleePattern string
	// CalleeCanonical is a regex matched against the callee with its root
	// identifier replaced by the module it was imported or required from
	// (JS/TS): `const cp = require('child_process'); cp.exec(x)` and
	// `import { exec } from 'node:child_process'; exec(x)` both canonicalize
	// to child_process.exec. A root with no import binding is left as written.
	CalleeCanonical string
	// CalleeResolved requires the callee's root identifier to be bound by an
	// import or require in the same file. It is what keeps a generic name
	// (request, got) from matching a local function of the same name.
	CalleeResolved bool
	// ArgumentMatchesAt requires the positional argument at Index to render
	// to text matching Pattern. The check is on the argument itself, not its
	// subtree.
	ArgumentMatchesAt *ArgumentTextPattern
	// DynamicStringArgumentIndex requires the argument at this index to be a
	// string built at runtime: a template literal with a ${} substitution or
	// a + concatenation. Used where building the string at all is the bug
	// (prisma.$queryRawUnsafe), so no taint is required.
	DynamicStringArgumentIndex *int
	// ArgumentReferencesErrorBinding requires an argument to reference a
	// caught error (JS/TS): the binding of an enclosing catch clause, the
	// first parameter of an enclosing err-first or .catch() callback, or a
	// variable assigned from one in the same function. It matches the
	// binding, not the name: a key or property spelled `error` is not a
	// reference, and neither are err.code / err.status style fields or a
	// comparison such as `err instanceof X`.
	ArgumentReferencesErrorBinding bool

	// RecursiveMergeUnguarded (assignment nodes, JS/TS) holds for the copy
	// statement of a hand-rolled recursive merge: `target[k] = source[k]`
	// inside a loop over source's keys, in a function that calls itself, with
	// no literal __proto__ / "constructor" / "prototype" key check anywhere in
	// that function. See engine/protopollute.go.
	RecursiveMergeUnguarded bool

	// HasEmptyExceptHandler requires a try_statement node to contain at least one
	// except clause whose body is just "pass" (see ir.ExceptHandler.IsEmptyBody).
	HasEmptyExceptHandler bool

	// ExceptHandler requires a try_statement node to have at least one except
	// / catch clause satisfying every constraint set on the pattern. Unlike
	// HasBareExcept and HasEmptyExceptHandler, which each test one property
	// of "any" clause, it tests all properties against the SAME clause --
	// "is there an empty handler that is also broad" cannot be expressed as
	// two independent any-clause checks.
	ExceptHandler *ExceptHandlerPattern

	// TryBodyCallsOnly matches a try_statement whose protected block makes at
	// least one call and every call's callee text matches this regex. Used
	// negated: a try that only parses or converts (JSON.parse, parseInt, new
	// URL) has an obvious, deliberate fallback when it fails.
	TryBodyCallsOnly string

	// ContextIdentifierMatches requires the name the matched expression's
	// value is bound to -- the assignment target, the object key, or for a
	// returned value the enclosing function's name -- to match this regex.
	// The name is normalised to lower snake_case first (sessionToken ->
	// session_token), so a pattern can anchor on word boundaries with
	// (^|_)token(_|$) instead of matching substrings. The climb stops at the
	// enclosing statement: Math.random() used for a captcha operand or a
	// shuffle never reaches a security-named binding.
	ContextIdentifierMatches string

	// EnclosingFunctionCalls requires the innermost enclosing function (or the
	// module, for top-level code) to contain a call whose callee text matches
	// this regex. Used negated, e.g. jwt.decode is only a missing-verification
	// bug when nothing in the same function verifies the token.
	EnclosingFunctionCalls string

	// EnclosingFunctionMentions requires the innermost enclosing function (or
	// module) to contain an identifier or literal matching this regex. Used
	// negated to recognise intent, e.g. an MD5 digest built inside a
	// "checksum" task is an integrity label, not a security control.
	EnclosingFunctionMentions string

	// DecoratedDefinitionMentions is EnclosingFunctionMentions for a decorator
	// node: a decorator sits beside the function or class it decorates, not
	// inside it, so the enclosing-function scope is the whole module. This
	// requires the decorated definition to contain an identifier or literal
	// matching the regex, e.g. a csrf_exempt view that never reads POST data
	// or the request body has no state change for a forged form to trigger.
	DecoratedDefinitionMentions string

	// ArgumentLiteralIndex narrows ArgumentLiteralMatches to one positional
	// argument (negative counts from the end), e.g. "the program spawned is a
	// shell" rather than "some literal somewhere in the argv is 'sh'".
	ArgumentLiteralIndex *int

	// AnyOf passes when at least one of the listed filters passes. Each entry
	// is a full Filter, so the keys inside one entry are ANDed together. It
	// exists because a rule's filter list is a conjunction, and sinks like
	// child_process.spawn are dangerous under any of several conditions
	// (tainted program, shell: true, or a shell interpreter with -c).
	AnyOf []Filter
}

// ExceptHandlerPattern constrains one except/catch clause. Every non-nil field
// must hold for the same clause. See ir.ExceptHandler for the recorded
// properties.
type ExceptHandlerPattern struct {
	// Bare: the clause names no exception type (Python "except:").
	Bare *bool
	// Empty: the handler body does nothing (Python "pass", JS "{}" or a
	// body holding only comments).
	Empty *bool
	// Broad: the clause catches everything -- bare, a JS catch (untyped), or
	// a catch-all type such as Exception, BaseException or Throwable. A
	// handler for FileNotFoundError or KeyError is narrow: swallowing it is
	// ordinary EAFP control flow, not a hidden failure.
	Broad *bool
	// Commented: the handler body contains a comment. An empty handler that
	// carries "// ignore" or "# best effort" documents a deliberate choice.
	Commented *bool
}

// MatchPattern is a typed description of what IR node pattern to find.
// Typed fields prevent map[string]interface{} schema drift.
type MatchPattern struct {
	Kind   string // IRNode kind to match (e.g. "call")
	Callee string // for call nodes: callee identifier text
	// CalleeSuffix, when true, matches Callee against a call's resolved
	// dotted-chain text as a dot-boundary suffix (e.g. "Response.Write"
	// also matches "context.Response.Write") instead of requiring full
	// equality. Ignored unless Callee has at least one dot — see
	// Validator, which rejects the combination outright rather than
	// silently downgrading it, since a single-segment callee (e.g. "eval")
	// would become dangerously broad under suffix matching.
	CalleeSuffix bool
	// AnyCallee marks a call rule that deliberately has no callee limit. It is
	// not enforced at runtime (see TestCallRulesDeclareCalleeScope).
	AnyCallee     bool
	Identifier    string // for identifier nodes: variable name
	Literal       string // for literal nodes: value (regex allowed)
	LHSIdentifier string // for assignment nodes: regex match on left-hand-side variable name
	RHSLiteral    string // for assignment nodes: regex match on right-hand-side text
	Filters       []Filter
}

// Rule is a parsed and validated security rule.
type Rule struct {
	ID            string
	Name          string
	Version       string
	Language      core.Language
	Category      string
	Severity      core.Severity
	Confidence    core.Confidence
	Description   string
	Message       string
	Tags          []string
	CWE           []string
	OWASP         []string
	References    []string
	Match         MatchPattern
	FixSuggestion string
	Rationale     string
	// Lifecycle is one of draft, validated, released, retired (see Validator).
	Lifecycle string
	// Tier is the output tier of this rule's findings: security (the default
	// when empty), hardening or quality. Non-security tiers are left out of
	// default scan output and counted in the report instead; --include-hardening
	// brings them back. See core.Tier.
	Tier core.Tier
	// UnprovenTier, when set (hardening or quality), is the tier a finding of
	// this rule takes when the rule is taint-gated but the finding's evidence
	// is only "matched" (proof label "unproven"). Empty means no override.
	UnprovenTier core.Tier
	// OncePerFile reports only the first match of this rule in each file. Set
	// it on rules that describe a file- or app-wide policy rather than a
	// per-call defect (an app-wide cors() default registered on several
	// routes is one policy, not one finding per route).
	OncePerFile bool
	// AggregateIdenticalCalls folds repeated, textually identical calls of
	// this rule in one file (same callee, same arguments) into the first
	// finding, which carries the occurrence count. It is opt-in per rule: it
	// is for a rule whose identical repeats describe one decision (a trace
	// callback installed the same way in every function), never a global
	// dedupe, because distinct calls in one file are distinct defects.
	AggregateIdenticalCalls bool
	// ReportAtDeclaration (JS/TS) moves a finding whose weak option comes
	// from a same-file options object passed by name (const opts = {...};
	// fn(x, opts)) to that declaration, and reports it once however many calls
	// read the object. Inline option literals keep the call as the location.
	ReportAtDeclaration bool
	// SkipContexts lists execution contexts the rule does not apply to.
	// "browser" covers inline <script> blocks in HTML, Angular modules
	// (importing @angular/core), "use client" React modules and files under
	// a frontend/ source root: a server-side sink such as log forging into
	// console.log has no meaning in a browser's devtools console.
	SkipContexts []string
	// Frameworks restricts the rule to files where one of these frameworks
	// was detected (names from internal/fwdetect, any confidence). Empty
	// means the rule is framework-agnostic and applies everywhere, as every
	// rule did before this field existed.
	Frameworks []string
	// SinkKind is the rule's declared sink kind (YAML sink_kind); empty when
	// absent (the loader then infers one from the first CWE onto each tainted
	// filter's SinkKind). "none" opts out of sink-kind sanitizer handling.
	SinkKind string
}

// Registry provides rule lookup by language and category.
type Registry interface {
	Add(rule *Rule)
	ByLanguage(lang core.Language) []*Rule
	ByCategory(category string) []*Rule
	ByTag(tag string) []*Rule
	All() []*Rule
}

// Loader reads Rule definitions from YAML files or embedded content.
type Loader interface {
	Load(source string) ([]*Rule, error)
	LoadDir(dir string) ([]*Rule, error)
}

// Validator checks Rule definitions for schema correctness.
type Validator interface {
	Validate(rule *Rule) []string // returns validation error messages
}
