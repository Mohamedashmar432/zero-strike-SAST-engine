// SPDX-License-Identifier: Apache-2.0

// Package version is the single source of truth for the ZeroStrike engine
// version, shared by cmd/zerostrike and cmd/zerostrike-bench (and, later,
// the disk cache's version-based invalidation).
package version

import "strconv"

// Version is the ZeroStrike engine version, overridden at build time via
// -ldflags "-X .../internal/version.Version=$TAG" for tagged releases.
// Defaults to "dev" for local/untagged builds.
var Version = "dev"

// MatchSemanticsRevision is bumped by hand whenever a change to the Go side of
// matching can produce different findings for byte-identical source: taint
// tiering, a new filter, file-role classification, inline suppression.
//
// It exists because the finding cache keys on EngineVersion, and Version alone
// cannot carry this. Version is injected at build time and stays "dev" for
// every local and CI build, so two binaries with materially different matching
// semantics were indistinguishable to the cache: the first scan after an
// upgrade served pre-change findings from disk. The rule-set hash does not
// cover it either, since that hashes only rule YAML.
//
// Revision history:
//
//	1 - baseline
//	2 - precision overhaul: file-role filtering, retired-rule enforcement,
//	    weak/strong taint tiering, argument_kind_not_at, inline suppressions,
//	    generic-detector secret filters, cross-engine credential dedup
//	3 - tainted_argument_min_index filter, so a sink can ignore leading
//	    plumbing arguments (fmt.Fprintf's io.Writer) while still treating
//	    every remaining argument as data
//	4 - Python import-alias canonicalization for rule dispatch, decorator
//	    nodes, callee_matches / decorator_stack_matches /
//	    enclosing_function_matches / argument_not_constant /
//	    written_file_matches filters, rhs_literal on return nodes, and HTML
//	    template-expression nodes
//	5 - output tiers (hardening/quality excluded by default), skip_contexts
//	    (browser), once_per_file, except_handler / try_body_calls_only /
//	    context_identifier_matches / enclosing_function_* / any_of /
//	    argument_literal_index filters, module-constant resolution for
//	    argument_literal_matches
//	6 - framework-aware taint seeding (internal/fwdetect): in a file with
//	    high-confidence framework evidence only entry-point parameters are
//	    seeded, plus the framework's request sources
//	7 - PHP precision: $_SERVER narrowed to request-derived keys as a taint source,
//	    honor_sql_sanitizers (taint.Result.SQLSafe), PHP generated-name path
//	    sanitizers
//	8 - Spring, Django, Flask, FastAPI, NestJS, Next.js, Gin and Echo profiles;
//	    annotation/decorator/parameter-type IR attributes; a framework only a
//	    manifest vouches for contributes its request accessors as sources
//	9 - nine rules retired on production false-positive evidence (ZS-JS-035,
//	    ZS-JS-011, ZS-TS-080, ZS-PY-004, ZS-CS-016, ZS-JS-012, ZS-PY-032,
//	    ZS-SEC-012, ZS-SEC-013)
//	10 - ZS-CS-049 retired on production false-positive evidence
//	11 - ZS-JS-065, ZS-PY-046, ZS-JS-024, ZS-TS-035 retired on production
//	    false-positive evidence
//	12 - match-level callee_pattern honoured (ZS-JAVA-052, -054, ZS-GO-050, -051,
//	    ZS-JS-188, -190, ZS-TS-189, -191); strict rule decoding
//	13 - Phase 1 precision: per-sink-kind sanitizer catalogue, inline sanitizers,
//	    residual taint, branch guards, constant summaries/tables, content test
//	    role, evidence labels
//	14 - Phase 2: opt-in two-pass cross-file scan (summaries, resolvers,
//	    incoming-parameter seeding), proof-gated sink rules ZS-PY-186, ZS-JS-191,
//	    ZS-JS-192, ZS-TS-192, ZS-JAVA-056..060, taint check on ZS-PY-005
//	15 - Phase 3: cross-file analysis on by default
//	16 - ZS-SEC-012/-013 restored with stricter placeholder filtering, ZS-SEC-033 (amqp);
//	    ZS-TS-081 demoted to hardening; fixed-host guard on axios SSRF rules; ZS-TS-158 skips process.env
const MatchSemanticsRevision = 16

// CacheKey returns the identity the finding and IR caches must key on, pairing
// the release version with the matching-semantics revision so that either one
// changing invalidates cached findings.
func CacheKey() string {
	return Version + "+match" + strconv.Itoa(MatchSemanticsRevision)
}
