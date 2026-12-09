# Twin cases

Each case is a pair of directories the real pipeline scans:

    benchmark/twins/<lang>/<case-id>/{case.yaml, vulnerable/, safe/}

`benchmark/twins/external/` (third-party suites) is skipped by the harness.
Fixtures are synthetic: no real credentials, no test-framework imports.

## case.yaml

    id: py-eval-basic
    rules: [ZS-PY-001]        # rules that own the sink
    cwes: [CWE-95]            # optional; defaults to the marker CWEs
    mechanism: rule           # rule | sanitizer:<id> | guard:<id> | summary | consttable | test-role
    requires_mechanism: true  # default true
    known_gap: {reason: "...", ticket: "..."}   # optional

## Markers

In `vulnerable/`, put a comment on the sink line:

    x = eval(data)  # zs-expect: CWE-95 ZS-PY-001

`zs-expect: CWE-n [ZS-XX-nnn]` (rule ID optional, pins the rule).

## Assertions

1. Every marker is hit (CWE contained in a finding, same file and start line, same rule if pinned).
2. No wanted-CWE finding on an unmarked line of `vulnerable/`.
3. `safe/` has no wanted-CWE finding.
4. The mechanism earns its place. `rule`: rescan `vulnerable/` with the rules disabled; at least
   one marker must be missed. Any other mechanism: rescan `safe/` with `Precision: "legacy"`;
   a wanted-CWE finding must appear. Skipped with `requires_mechanism: false`.

Known gaps are strict: a failing gap case passes with a log line; a passing one fails with
"known gap fixed: remove known_gap and promote".

## Running

    CGO_ENABLED=1 go test ./internal/twin/            # ZS_TWIN_REPORT=out.json for a JSON report
