// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/langreg"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/pipeline"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/portal"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/report"
	htmlreport "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/report/html"
	jsonreport "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/report/json"
	sarifreport "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/report/sarif"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/version"
)

// parseLanguages maps --lang flag values to core.Language. Unrecognized
// values are silently dropped here (pipeline.New validates the result
// against langreg and fails fast on anything actually unsupported) — but
// every langreg-registered language must have a case here, or its --lang
// flag silently falls back to auto-detect instead of restricting the scan.
func parseLanguages(raw []string) []core.Language {
	var langs []core.Language
	for _, l := range raw {
		switch strings.ToLower(l) {
		case "python":
			langs = append(langs, core.LangPython)
		case "javascript", "js":
			langs = append(langs, core.LangJavaScript)
		case "typescript", "ts":
			langs = append(langs, core.LangTypeScript)
		case "csharp", "cs":
			langs = append(langs, core.LangCSharp)
		case "go":
			langs = append(langs, core.LangGo)
		case "php":
			langs = append(langs, core.LangPHP)
		case "java":
			langs = append(langs, core.LangJava)
		case "html", "htm":
			langs = append(langs, core.LangHTML)
		}
	}
	return langs
}

// noParsersRegisteredWarning returns a warning message when registeredLangs
// is 0 (a CGo-less build has no language parsers registered, so SAST
// scanning silently finds nothing regardless of input), or "" otherwise.
func noParsersRegisteredWarning(registeredLangs int) string {
	msg := langreg.NoParsersMessage(registeredLangs)
	if msg == "" {
		return ""
	}
	// A scan degrades rather than fails here: the pure-Go secrets, SCA, and
	// framework scanners still produce real findings, so the run is worth
	// completing as long as the SAST gap is stated. zerostrike-bench makes
	// the opposite call and exits non-zero, because a partial scan is useful
	// but a partial *score* is just a wrong number.
	return "WARNING: " + msg + " Secrets/SCA/framework checks still run."
}

// parseGroupBy maps a --group-by flag value to a report.GroupBy. It is
// validated up front (before the pipeline runs) so an invalid value fails
// fast instead of only surfacing after a potentially expensive scan.
func parseGroupBy(raw string) (report.GroupBy, error) {
	switch raw {
	case "", "none":
		return report.GroupByNone, nil
	case "file":
		return report.GroupByFile, nil
	case "rule":
		return report.GroupByRule, nil
	case "severity":
		return report.GroupBySeverity, nil
	case "language":
		return report.GroupByLanguage, nil
	default:
		return "", fmt.Errorf("unsupported --group-by %q (supported: file, rule, severity, language)", raw)
	}
}

// tierExcludedNotice is the stderr line telling the user that hardening- or
// quality-tier findings were held back, so the exclusion is never silent even
// for someone who does not read the report's Stats block. "" when nothing was
// excluded.
func tierExcludedNotice(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("note: %d hardening/quality-tier finding(s) not shown (see Stats.TierExcludedByRule); re-run with --include-hardening to list them", n)
}

func scanCmd() *cobra.Command {
	var (
		flagFormat       string
		flagOutput       string
		flagLang         []string
		flagRules        string
		flagExtraRules   string
		flagNoCache      bool
		flagWorkers      int
		flagEnableSec    bool
		flagEnableSCA    bool
		flagEnableIOC    bool // deprecated no-op: IOC is on by default
		flagNoIOC        bool
		flagIOCFeed      string
		flagEnableFW     bool
		flagEnableGraphs bool
		flagSCAError     string
		flagAllowFile    string
		flagExcludeDirs  []string
		flagIncludeTests bool
		flagIncludeHard  bool
		flagGroupBy      string
		flagFailOnEv     string
		flagPrecision    string
		flagCrossFile    string
		flagServer       string
		flagToken        string
		flagProjectID    string
		flagScanLabel    string
		flagTimeout      time.Duration
	)

	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "Scan a directory for security issues",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rootPath := args[0]

			// Every scan runs under a deadline. Nothing else bounds a run: the
			// pipeline's stages take a context but nobody used to cancel it, so a
			// pathological repo (a dependency set large enough to make the SCA
			// stage's network round trips add up, an unreadable tree, a parser
			// that will not finish) left the process alive indefinitely -- a CI
			// runner burning hours, or a portal scan sitting at "pending" with no
			// report and no error to show for it.
			ctx, cancel := context.WithTimeout(context.Background(), flagTimeout)
			defer cancel()

			// Validated early so a bad --group-by fails before the scan runs.
			// --format is still validated late, after the scan, in the reporter
			// switch below — that's pre-existing and out of this flag's scope,
			// not an oversight to "fix" by moving one to match the other.
			groupBy, err := parseGroupBy(flagGroupBy)
			if err != nil {
				return err
			}
			failOnEvidence, err := parseFailOnEvidence(flagFailOnEv)
			if err != nil {
				return err
			}

			// Same fail-fast tier as --group-by: a partial set of the upload
			// flags is almost certainly a forgotten flag, not an intentional
			// local-only scan.
			if err := uploadFlagsError(flagServer, flagToken); err != nil {
				return err
			}
			upload := uploadEnabled(flagServer, flagToken)
			if flagProjectID != "" {
				fmt.Fprintln(os.Stderr, "warning: --project-id is deprecated and ignored; the token alone determines the project")
			}

			// Hoisted up from their old post-pipe.Run position: upload mode's
			// CreateScan call (below) needs them before the pipeline runs.
			hostname, _ := os.Hostname()
			absRoot, _ := filepath.Abs(rootPath)
			gitCommit, gitBranch, gitRepoURL := gitInfo(ctx, absRoot)

			if flagPrecision != "" && flagPrecision != "default" && flagPrecision != "legacy" {
				return fmt.Errorf("--precision must be default or legacy, got %q", flagPrecision)
			}
			if flagCrossFile != "" && flagCrossFile != "on" && flagCrossFile != "off" {
				return fmt.Errorf("--cross-file must be on or off, got %q", flagCrossFile)
			}
			cfg := pipeline.ScanConfig{
				Precision:             flagPrecision,
				CrossFile:             flagCrossFile,
				RootPath:              rootPath,
				Languages:             parseLanguages(flagLang),
				OutputFormat:          flagFormat,
				OutputFile:            flagOutput,
				RulesDir:              flagRules,
				ExtraRulesDir:         flagExtraRules,
				WorkerCount:           flagWorkers,
				NoCache:               flagNoCache,
				EnableSecrets:         flagEnableSec,
				EnableSCA:             flagEnableSCA,
				EnableIOC:             !flagNoIOC,
				IOCFeed:               flagIOCFeed,
				EnableFrameworkChecks: flagEnableFW,
				EnableGraphs:          flagEnableGraphs,
				SCAOnError:            flagSCAError,
				AllowFile:             flagAllowFile,
				ExcludeDirs:           flagExcludeDirs,
				IncludeTests:          flagIncludeTests,
				IncludeHardening:      flagIncludeHard,
			}

			pipe, err := pipeline.New(cfg)
			if err != nil {
				return fmt.Errorf("pipeline.New: %w", err)
			}

			// Upload mode's pre-flight: register the scan with the portal
			// BEFORE running the pipeline. A 401 (invalid/expired/revoked
			// token) must skip the pipeline entirely rather than run an
			// expensive scan nobody can report.
			var portalClient *portal.Client
			var scanID string
			var exemptions []portal.Exemption
			if upload {
				portalClient = portal.New(flagServer, flagToken)
				resp, err := portalClient.CreateScan(ctx, portal.CreateScanRequest{
					ScannerVersion: version.Version,
					Hostname:       hostname,
					GitCommit:      gitCommit,
					Branch:         gitBranch,
					RepoURL:        gitRepoURL,
					ScanLabel:      flagScanLabel,
				})
				if err != nil {
					fmt.Fprintln(os.Stderr, describePortalError("create scan", err))
					os.Exit(2)
				}
				scanID = resp.ScanID
				exemptions = resp.AcceptedExemptions
				fmt.Fprintf(os.Stderr, "scan registered for project %q (%s)\n", resp.ProjectName, resp.ProjectID)
			} else if path := os.Getenv(exemptionsFileEnv); path != "" {
				// Fail towards blocking: an unreadable list leaves every finding counted.
				var lerr error
				if exemptions, lerr = loadExemptionsFile(path); lerr != nil {
					fmt.Fprintf(os.Stderr, "warning: could not read admin-accepted exemptions (%v); every finding will count\n", lerr)
				}
			}

			// langreg is populated by each language package's cgo-gated init();
			// zero entries means this binary was built with CGO_ENABLED=0, so
			// SAST scanning is a silent no-op regardless of what files exist.
			// Without this, a no-CGo build "successfully" produces a
			// near-findings-free report that reads as a clean scan instead of a
			// misconfigured one (see QA Sprint 23: a stale no-CGo binary scored
			// ~1% detection across 5 known-vulnerable repos before anyone
			// noticed the build, not the engine, was at fault).
			if msg := noParsersRegisteredWarning(len(langreg.All())); msg != "" {
				fmt.Fprintln(os.Stderr, msg)
			}

			start := time.Now()
			result, err := pipe.Run(ctx)
			elapsed := time.Since(start)
			if err == nil && ctx.Err() != nil {
				// The deadline cuts stages short without necessarily surfacing an
				// error of its own -- SAST workers simply stop pulling files and
				// SCA degrades to a warning -- so the report would look complete
				// while missing most of the repo. A timed-out scan is a failed
				// scan, not a clean one.
				err = fmt.Errorf(
					"scan timed out after %s (raise --timeout, or exclude large generated/vendored "+
						"directories with --exclude-dir)", flagTimeout)
			}
			if err != nil {
				if upload {
					// Best-effort: don't leave the portal showing a
					// permanently-"pending" scan with no explanation. This
					// doesn't change the exit code below — a pipeline
					// failure stays in the pre-existing error-return bucket.
					if uerr := portalClient.UpdateStatus(ctx, scanID, "failed", err.Error()); uerr != nil {
						fmt.Fprintf(os.Stderr, "warning: could not report pipeline failure to portal: %v\n", uerr)
					}
				}
				return fmt.Errorf("scan failed: %w", err)
			}

			// Admin-accepted exemptions (false positive / accepted dependency risk) are still
			// detected and reported, but leave the counted findings: the stats, the exit code and the
			// Findings array the CI gate greps all exclude them.
			var exempted []report.ExemptedFinding
			result.Findings, exempted = applyExemptions(result.Findings, exemptions, rootPath, absRoot)
			if len(exempted) > 0 {
				fmt.Fprintf(os.Stderr, "thinkShield: %d finding(s) accepted by a portal admin (false positive / accepted risk) -- reported, not counted\n", len(exempted))
			}

			// Build stats
			stats := report.ScanStats{
				FilesScanned:  result.FilesScanned,
				FilesSkipped:  result.FilesSkipped,
				TotalFindings: len(result.Findings),
				Suppressed:    result.Suppressed,

				AcceptedExemptions: len(exempted),

				TierExcluded:       result.TierExcluded,
				TierExcludedByRule: result.TierExcludedByRule,
				BySeverity:         make(map[core.Severity]int),
				ByLanguage:         make(map[core.Language]int),
				ByCategory:         make(map[string]int),
				ByScanner:          make(map[string]int),
				ByKind:             make(map[core.FindingKind]int),
			}

			for _, f := range result.Findings {
				stats.ByScanner[string(f.Kind)]++
				stats.ByKind[f.Kind]++
				if f.Config != nil && f.Config.Framework != "" {
					if stats.ByFramework == nil {
						stats.ByFramework = make(map[string]int)
					}
					stats.ByFramework[f.Config.Framework]++
				}
				stats.BySeverity[f.Severity]++
				if f.Language != "" && f.Language != core.LangUnknown {
					stats.ByLanguage[f.Language]++
				}
				if f.Category != "" {
					stats.ByCategory[f.Category]++
				}
			}

			// Build diagnostics
			var diags []analyzer.Diagnostic
			for _, d := range result.Diagnostics {
				// A skipped dependency scan reads as "no vulnerable dependencies" to every CI gate,
				// so it must be visible in the build log, not only inside the report.
				if strings.HasPrefix(d.Message, "SCA scan skipped") {
					fmt.Fprintf(os.Stderr, "WARNING: dependency vulnerabilities were NOT checked: %s\n", d.Message)
				}
				diags = append(diags, analyzer.Diagnostic{
					Severity: "info",
					Message:  d.Message,
					Location: &core.Location{File: d.File},
				})
			}

			rep := &report.Report{
				ScanID:         uuid.New().String(),
				ScannerVersion: version.Version,
				StartedAt:      start,
				Duration:       elapsed,
				RootPath:       absRoot,
				GitCommit:      gitCommit,
				Branch:         gitBranch,
				Hostname:       hostname,
				Findings:           result.Findings,
				AcceptedExemptions: exempted,
				Dependencies:       buildDependencyRefs(result.Dependencies, rootPath, absRoot),
				Frameworks:         buildFrameworkRefs(result.Frameworks),
				Stats:              stats,
				Diagnostics:    diags,
				GroupBy:        groupBy,
			}

			// Select reporter
			var repObj report.Reporter
			switch flagFormat {
			case "json", "":
				repObj = jsonreport.New()
			case "sarif":
				repObj = sarifreport.New()
			case "html":
				repObj = htmlreport.New()
			default:
				return fmt.Errorf("unsupported format %q (supported: json, sarif, html)", flagFormat)
			}

			var out *os.File
			if flagOutput != "" {
				var err error
				out, err = os.Create(flagOutput)
				if err != nil {
					return fmt.Errorf("create output: %w", err)
				}
				defer out.Close()
			} else {
				out = os.Stdout
			}

			if err := repObj.Render(rep, out); err != nil {
				return fmt.Errorf("render: %w", err)
			}
			if msg := tierExcludedNotice(result.TierExcluded); msg != "" {
				fmt.Fprintln(os.Stderr, msg)
			}
			// Local --output writing is now fully done — everything below is
			// additive upload; a network failure here can never cost the
			// user their local report.

			uploadFailed := false
			if upload {
				jsonBody, err := buildUploadJSON(rep)
				if err != nil {
					fmt.Fprintln(os.Stderr, describePortalError("render JSON for upload", err))
					uploadFailed = true
				} else if err := portalClient.UploadJSON(ctx, scanID, jsonBody); err != nil {
					fmt.Fprintln(os.Stderr, describePortalError("upload JSON report", err))
					uploadFailed = true
				}

				// HTML is optional — per the portal contract, only the JSON
				// upload flips the scan's status, so an HTML failure just warns.
				var htmlBuf bytes.Buffer
				if err := htmlreport.New().Render(rep, &htmlBuf); err != nil {
					fmt.Fprintf(os.Stderr, "warning: could not render HTML for upload: %v\n", err)
				} else if err := portalClient.UploadHTML(ctx, scanID, htmlBuf.Bytes()); err != nil {
					fmt.Fprintf(os.Stderr, "warning: HTML upload failed: %v\n", err)
				}
			}

			if code := decideExitCode(result.Findings, failOnEvidence, uploadFailed); code != 0 {
				os.Exit(code)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&flagFormat, "format", "f", "json", "output format: json|sarif|html")
	cmd.Flags().StringVarP(&flagOutput, "output", "o", "", "output file (default: stdout)")
	cmd.Flags().StringSliceVar(&flagLang, "lang", nil, "languages to scan (default: auto-detect)")
	cmd.Flags().StringVar(&flagRules, "rules", "", "rules directory (default: embedded)")
	cmd.Flags().StringVar(&flagExtraRules, "extra-rules", "", "directory of extra YAML rules loaded in addition to the active rules (IDs must not collide)")
	cmd.Flags().BoolVar(&flagNoCache, "no-cache", false, "disable file cache")
	cmd.Flags().IntVar(&flagWorkers, "workers", 0, "worker count (default: NumCPU)")
	cmd.Flags().BoolVar(&flagEnableSec, "enable-secrets", false, "enable the Secrets scanner")
	cmd.Flags().BoolVar(&flagEnableSCA, "enable-sca", false, "enable the SCA/OSV dependency scanner")
	cmd.Flags().BoolVar(&flagNoIOC, "no-ioc", false, "turn off the indicator-of-compromise scanner (install-hook downloaders, encoded payloads, web/reverse shells, miners, exfil endpoints, compromised actions), which is on by default")
	cmd.Flags().BoolVar(&flagEnableIOC, "enable-ioc", false, "deprecated: the IOC scanner is on by default; accepted so existing pipelines keep working")
	_ = cmd.Flags().MarkHidden("enable-ioc")
	cmd.Flags().StringVar(&flagIOCFeed, "ioc-feed", "", "organisation IOC feed file (domain:/ip:/url:/sha256: per line); cannot be combined with --no-ioc")
	cmd.Flags().BoolVar(&flagEnableFW, "enable-framework-checks", false, "enable the framework misconfiguration scanner")
	cmd.Flags().BoolVar(&flagEnableGraphs, "enable-graphs", false, "enable CFG/DFG-based path-sensitive taint reporting (Python only)")
	cmd.Flags().StringVar(&flagSCAError, "sca-on-error", "warn", "SCA on network error: warn|fail")
	cmd.Flags().StringVar(&flagAllowFile, "allow-file", "", "path to allowlist YAML (default: <root>/.zs-allow.yaml)")
	cmd.Flags().StringSliceVar(&flagExcludeDirs, "exclude-dir", nil, "directory names to skip, e.g. --exclude-dir gen --exclude-dir templates")
	cmd.Flags().BoolVar(&flagIncludeTests, "include-tests", false, "scan test/fixture paths too (tests/, testdata/, conftest.py, *_test.go, *.spec.ts, ...); off by default because production rule semantics do not hold there")
	cmd.Flags().BoolVar(&flagIncludeHard, "include-hardening", false, "also report hardening- and quality-tier findings (missing SRI, unpinned first-party CI actions, missing helmet, bare except:, ...); off by default because they have no exploit path of their own. Excluded findings are always counted in Stats.TierExcluded")
	cmd.Flags().StringVar(&flagGroupBy, "group-by", "", "group findings in the report: file|rule|severity|language (default: no grouping for json, severity for html; ignored by sarif)")
	cmd.Flags().StringVar(&flagCrossFile, "cross-file", "on", "cross-file analysis: on (default) | off (fallback)")
	cmd.Flags().StringVar(&flagPrecision, "precision", "default", "precision mode: default | legacy (revision-12 behaviour, escape hatch)")
	cmd.Flags().StringVar(&flagFailOnEv, "fail-on-evidence", "", "exit 1 only when a finding has at least this evidence level: matched|data-flow|cross-file-flow (default: any finding exits 1)")
	cmd.Flags().StringVar(&flagServer, "server", "", "portal server base URL (enables report upload together with --token)")
	cmd.Flags().StringVar(&flagToken, "token", "", "portal project token — alone determines which project a scan belongs to")
	cmd.Flags().StringVar(&flagProjectID, "project-id", "", "deprecated, ignored — the project token alone determines the project")
	cmd.Flags().DurationVar(&flagTimeout, "timeout", 30*time.Minute, "maximum wall-clock time for the whole scan")
	cmd.Flags().StringVar(&flagScanLabel, "scan-label", "", "optional label for this scan, shown in the portal")

	return cmd
}
