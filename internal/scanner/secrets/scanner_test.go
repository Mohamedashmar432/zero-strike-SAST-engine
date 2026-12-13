package secrets

import (
	"context"
	"strings"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/walker"
)

func TestSecretsScanner_AWSKey(t *testing.T) {
	fs := scanContent("test.py", []byte(`aws_key = "AKIAIOSFODNN7EXAMPLE"`))
	if len(fs) == 0 {
		t.Fatal("expected finding for AWS key, got none")
	}
	f := fs[0]
	if f.RuleID != "ZS-SEC-001" {
		t.Errorf("RuleID = %q, want ZS-SEC-001", f.RuleID)
	}
	if f.Kind != core.FindingKindSecret {
		t.Errorf("Kind = %q, want secret", f.Kind)
	}
	if f.Secret == nil || f.Secret.DetectorID != "aws-access-key" {
		t.Errorf("Secret.DetectorID = %v, want aws-access-key", f.Secret)
	}
}

func TestSecretsScanner_GitHubToken(t *testing.T) {
	token := "ghp_" + strings.Repeat("a", 36)
	fs := scanContent("config.js", []byte(`const token = "`+token+`"`))
	if len(fs) == 0 {
		t.Fatal("expected finding for GitHub token, got none")
	}
	if fs[0].RuleID != "ZS-SEC-002" {
		t.Errorf("RuleID = %q, want ZS-SEC-002", fs[0].RuleID)
	}
}

func TestSecretsScanner_PrivateKeyPEM(t *testing.T) {
	fs := scanContent("key.pem", []byte("-----BEGIN RSA PRIVATE KEY-----\n"+strings.Repeat("FAKE", 16)))
	if len(fs) == 0 {
		t.Fatal("expected finding for PEM private key, got none")
	}
	if fs[0].RuleID != "ZS-SEC-005" {
		t.Errorf("RuleID = %q, want ZS-SEC-005", fs[0].RuleID)
	}
}

func TestSecretsScanner_BinaryFileSkipped(t *testing.T) {
	sc := New()
	entry := walker.FileEntry{Path: "binary.bin", IsBinary: true}
	if sc.Accepts(entry) {
		t.Error("Accepts should return false for binary files")
	}
}

func TestSecretsFingerprint_SameSecretSameFingerprint(t *testing.T) {
	data := []byte(`aws_key = "AKIAIOSFODNN7EXAMPLE"`)
	fs1 := scanContent("file1.py", data)
	fs2 := scanContent("file2.py", data)
	if len(fs1) == 0 || len(fs2) == 0 {
		t.Fatal("expected findings in both files")
	}
	if fs1[0].Fingerprint != fs2[0].Fingerprint {
		t.Errorf("same secret in two files should produce same fingerprint: %q vs %q",
			fs1[0].Fingerprint, fs2[0].Fingerprint)
	}
}

func TestSecretsFingerprint_DiffSecretDiffFingerprint(t *testing.T) {
	fs1 := scanContent("f.py", []byte(`k = "AKIAIOSFODNN7EXAMPLE"`))
	fs2 := scanContent("f.py", []byte(`k = "AKIAJLGZNNREXAMPLE2X"`))
	if len(fs1) == 0 || len(fs2) == 0 {
		t.Fatal("expected findings")
	}
	if fs1[0].Fingerprint == fs2[0].Fingerprint {
		t.Error("different secrets should produce different fingerprints")
	}
}

func TestSecretsScanner_LowEntropyNotFlagged(t *testing.T) {
	// "aaaaaaaaaaaaaaaaaaaaaa" has entropy ~0 — should be filtered by SEC-003
	fs := scanContent("config.py", []byte(`api_key = "aaaaaaaaaaaaaaaaaaaaaa"`))
	for _, f := range fs {
		if f.RuleID == "ZS-SEC-003" {
			t.Error("low-entropy API key should not be flagged by ZS-SEC-003")
		}
	}
}

func TestSecretsScanner_APIKey_HighEntropy(t *testing.T) {
	// High-entropy API key should be flagged by ZS-SEC-003
	fs := scanContent("config.py", []byte(`api_key = "aB3xZ9kLmN2pQrStUvWxYz"`))
	found := false
	for _, f := range fs {
		if f.RuleID == "ZS-SEC-003" {
			found = true
		}
	}
	if !found {
		t.Error("high-entropy API key should be flagged by ZS-SEC-003")
	}
}

func TestSecretsScanner_HardcodedPassword(t *testing.T) {
	// Hardcoded password should be flagged by ZS-SEC-004
	fs := scanContent("app.py", []byte(`password = "SuperSecret123!"`))
	found := false
	for _, f := range fs {
		if f.RuleID == "ZS-SEC-004" {
			found = true
		}
	}
	if !found {
		t.Error("hardcoded password should be flagged by ZS-SEC-004")
	}
}

func TestSecretsScanner_Scan(t *testing.T) {
	// Integration smoke test using a temp file — no CGo needed
	sc := New()
	_, _, err := sc.Scan(context.Background(), []walker.FileEntry{})
	if err != nil {
		t.Errorf("Scan on empty slice should not error: %v", err)
	}
}

func TestSecretsScanner_SendGrid(t *testing.T) {
	sgKey := "SG.abcdefghijklmnopqrstuv.1234567890abcdefghijklmnopqrstuvwxyz1234567"
	fs := scanContent("mailer.js", []byte(`const key = "`+sgKey+`"`))
	if len(fs) == 0 || fs[0].RuleID != "ZS-SEC-006" {
		t.Errorf("expected ZS-SEC-006, got %+v", fs)
	}
}

func TestSecretsScanner_SlackToken(t *testing.T) {
	// Synthetic fixture, split so the literal does not trip push protection
	slackToken := "xoxb-" + "123456789012-abcdefghijklmnopqrstuvwx"
	fs := scanContent("slack.py", []byte(`token = "`+slackToken+`"`))
	if len(fs) == 0 || fs[0].RuleID != "ZS-SEC-007" {
		t.Errorf("expected ZS-SEC-007, got %+v", fs)
	}
}

func TestSecretsScanner_StripeKey(t *testing.T) {
	// Synthetic fixture, split so the literal does not trip push protection
	stripeKey := "sk_" + "live_123456789012345678901234"
	fs := scanContent("billing.go", []byte(`key := "`+stripeKey+`"`))
	if len(fs) == 0 || fs[0].RuleID != "ZS-SEC-008" {
		t.Errorf("expected ZS-SEC-008, got %+v", fs)
	}
}

func TestSecretsScanner_GoogleCloudKey(t *testing.T) {
	fs := scanContent("gcp.ts", []byte(`const gcpKey = "AIzaSyD-1234567890abcdefghijklmnopqrstuv"`))
	if len(fs) == 0 || fs[0].RuleID != "ZS-SEC-009" {
		t.Errorf("expected ZS-SEC-009, got %+v", fs)
	}
}

// ZS-SEC-011 is retired for measured precision (0 TP / 8 FP), see commit
// 37cf7e3 and the note on the detector.
func TestSecretsScanner_JWTTokenRetiredDoesNotFire(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	fs := scanContent("auth.py", []byte(`token = "`+jwt+`"`))
	if f := findRule(fs, "ZS-SEC-011"); f != nil {
		t.Errorf("ZS-SEC-011 is retired and must not fire, got %+v", f)
	}
}

// The JSON/YAML secret detector keeps firing on a real signing secret and drops
// the measured false-positive shapes: a JWT value, a call expression and a
// hashed_secret key.
func TestSecretsScanner_JSONYAMLSecretFalsePositiveShapes(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
	for _, line := range []string{
		`var token = "` + jwt + `";`,
		`debug.append("Token: ").append(escape(token)).append("x");`,
		`"hashed_secret": "a56a7608de9047f2afb496a055eca253399f55af",`,
	} {
		if f := findRule(scanContent("x.js", []byte(line)), "ZS-SEC-016"); f != nil {
			t.Errorf("unexpected ZS-SEC-016 for %q", line)
		}
	}
	for _, c := range []struct{ path, line string }{
		{"docs/jwt.adoc", `"refresh_token":"4a9a0b1eac1a34201b3c5659944e8b7"`},
		{"Jwt.java", `private static final byte[] SECRET = "synthetic-demo-hs256-secret-do-not-reuse".getBytes();`},
	} {
		if f := findRule(scanContent(c.path, []byte(c.line)), "ZS-SEC-016"); f != nil {
			t.Errorf("unexpected ZS-SEC-016 for %q in %s", c.line, c.path)
		}
	}
	real := `    cookieSecret: "synthetic-cookie-secret-value",`
	if f := findRule(scanContent("config/all.js", []byte(real)), "ZS-SEC-016"); f == nil {
		t.Errorf("ZS-SEC-016 must still fire on %q", real)
	}
}

func TestSecretsScanner_DatabaseURIs(t *testing.T) {
	tests := []struct {
		name   string
		line   string
		ruleID string
	}{
		{"mysql", `db_uri = "mysql://root:superpassword@127.0.0.1:3306/app"`, "ZS-SEC-014"},
		{"redis", `db_uri = "redis://:mypassword123@redis.internal:6379"`, "ZS-SEC-015"},
	}
	for _, tc := range tests {
		fs := scanContent("config.env", []byte(tc.line))
		if len(fs) == 0 || fs[0].RuleID != tc.ruleID {
			t.Errorf("%s: expected %s, got %+v", tc.name, tc.ruleID, fs)
		}
	}
}

func hasRule(findings []core.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestSecretsScanner_PyPIAndNPM(t *testing.T) {
	fs1 := scanContent(".pypirc", []byte(`password = pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4LTkwYWItY2RlZi0xMjM0LTU2Nzg5MGFiY2RlZgACKFsyXVszXQ`))
	if !hasRule(fs1, "ZS-SEC-020") {
		t.Errorf("expected ZS-SEC-020, got %+v", fs1)
	}
	fs2 := scanContent(".npmrc", []byte(`//registry.npmjs.org/:_authToken=npm_1234567890abcdefghijklmnopqrstuvwx`))
	if !hasRule(fs2, "ZS-SEC-021") {
		t.Errorf("expected ZS-SEC-021, got %+v", fs2)
	}
}

func TestSecretsScanner_OpenAI(t *testing.T) {
	fs := scanContent("ai.py", []byte(`client = OpenAI(api_key="sk-proj-1234567890abcdefghijklmnopqrstuvwxyz1234567890")`))
	if !hasRule(fs, "ZS-SEC-026") {
		t.Errorf("expected ZS-SEC-026 in findings, got %+v", fs)
	}
}

// A boolean kwarg whose value is a call on a module name is code, not a key:
// the unquoted match used to capture the module name.
func TestSecretsScanner_APIKey_CallExpressionNotFlagged(t *testing.T) {
	for _, line := range []string{
		`    has_api_key=ai_provider_config_service.has_api_key(config),`,
		`    api_key=provider_config_service(config)`,
		`    api_key = provider_settings_lookup`,
		`    api_key=settings_registry_entries[0]`,
	} {
		if hasRule(scanContent("service.py", []byte(line)), "ZS-SEC-003") {
			t.Errorf("code reference must not be reported as a generic API key: %q", line)
		}
	}
}

// Real keys keep firing: unquoted YAML values, quoted values (even when
// snake_case shaped), and a mixed-case token.
func TestSecretsScanner_APIKey_UnquotedYAMLStillFlagged(t *testing.T) {
	for _, line := range []string{
		`api_key: Zk3Qp9Lm2Xv7Bn4Tr8Wc1Yd6Hs5Jf0Ga`,
		`api_key = "provider_config_service_abcdef"`,
		`apiKey: 'aB3xZ9kLmN2pQrStUvWxYz'`,
	} {
		if !hasRule(scanContent("settings.yaml", []byte(line)), "ZS-SEC-003") {
			t.Errorf("expected ZS-SEC-003 on %q", line)
		}
	}
}

func TestJSONYAMLSecretCWEFollowsKeyRole(t *testing.T) {
	cases := []struct {
		line string
		cwe  string
	}{
		{`    cookieSecret: "synthetic-cookie-secret-value",`, "CWE-321"},
		{`    "jwt_secret": "synthetic-jwt-secret-value"`, "CWE-321"},
		{`    secret: "synthetic-session-secret-value"`, "CWE-321"},
		{`    client_secret: "synthetic-oauth-secret-value"`, "CWE-798"},
		{`    access_token: "synthetic-access-token-value"`, "CWE-798"},
	}
	for _, c := range cases {
		var got string
		for _, f := range scanContent("config/all.js", []byte(c.line)) {
			if f.RuleID == "ZS-SEC-016" && len(f.CWE) == 1 {
				got = f.CWE[0]
			}
		}
		if got != c.cwe {
			t.Errorf("%q: ZS-SEC-016 CWE = %q, want %q", c.line, got, c.cwe)
		}
	}
}

// Connection strings whose credentials are a slot or a documentation stand-in
// are not committed secrets; the same URIs with a literal password still are.
func TestSecretsScanner_URIPlaceholderCredentials(t *testing.T) {
	clean := []string{
		`uri = "mongodb://user:password@localhost:27017/app"`,
		`uri = "mongodb+srv://username:password@cluster0.mongodb.net/db"`,
		`uri = "mongodb://<username>:<password>@cluster0.mongodb.net/db"`,
		`uri = "postgresql://user:pass@localhost:5432/app"`,
		`uri = "postgres://[user]:[password]@db.host.com/app"`,
		`uri = "postgresql://%s:%s@db.host.com:5432/app"`,
		`uri = "postgresql://{user}:{password}@db.host.com:5432/app"`,
		`uri = "postgresql://app:$DB_PASSWORD@db.host.com:5432/app"`,
		`uri = "mysql://root:********@db.host.com:3306/app"`,
		`uri = "redis://:password@redis.internal:6379"`,
	}
	for _, line := range clean {
		if fs := scanContent("config.env", []byte(line)); len(fs) != 0 {
			t.Errorf("placeholder URI reported: %s -> %+v", line, fs)
		}
	}
	real := []string{
		`uri = "mysql://root:superpassword@127.0.0.1:3306/app"`,
	}
	for _, line := range real {
		if fs := scanContent("config.env", []byte(line)); len(fs) == 0 {
			t.Errorf("literal credential URI not reported: %s", line)
		}
	}
}

// Connection strings with a literal password are reported for every supported
// scheme; stand-in words and run-time lookups are not.
func TestSecretsScanner_DBURIsReportedWhenLiteral(t *testing.T) {
	hit := map[string]string{
		`const MONGODB_URI = 'mongodb+srv://appuser:Zq8vLm2xTp9w@cluster0.mongo-host.net/app';`: "ZS-SEC-012",
		`db_uri = "postgresql://user:pass12345@db.host.com:5432/production"`:                     "ZS-SEC-013",
		`const q = 'amqps://worker:Hk7sPq3nVb2m@mq.internal-host.net/vh';`:                      "ZS-SEC-033",
	}
	for line, rule := range hit {
		found := false
		for _, f := range scanContent("src/config.js", []byte(line)) {
			if f.RuleID == rule {
				found = true
			}
		}
		if !found {
			t.Errorf("%s not reported for %s", rule, line)
		}
	}
	for _, line := range []string{
		`const u = 'mongodb+srv://appuser:changeme@cluster0.mongodb.net/app';`,
		`const u = 'mongodb://appuser:' + process.env.DB_PASS + '@host/app';`,
		"const u = `mongodb://appuser:${pw}@host/app`;",
		`const u = 'amqp://guest:<password>@mq/vh';`,
	} {
		if fs := scanContent("src/config.js", []byte(line)); len(fs) != 0 {
			t.Errorf("placeholder reported: %s -> %+v", line, fs)
		}
	}
}

func fakeBody() string { return strings.Repeat("FAKE", 16) }

func TestPEM_HeaderOnlyNotReported(t *testing.T) {
	for name, src := range map[string]string{
		"concat":  `String h = "-----BEGIN PRIVATE KEY-----\n" + body;`,
		"prose":   "// the file starts with -----BEGIN RSA PRIVATE KEY-----\nint x = 1;\n",
		"regex":   `Pattern.compile("-----BEGIN (RSA )?PRIVATE KEY-----");`,
		"short":   "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n",
		"farBody": "-----BEGIN PRIVATE KEY-----\na\nb\nc\n" + fakeBody() + fakeBody() + "\n",
	} {
		for _, f := range scanContent("k.txt", []byte(src)) {
			if f.RuleID == "ZS-SEC-005" {
				t.Errorf("%s: header-only PEM reported", name)
			}
		}
	}
}

func TestPEM_WithBodyReported(t *testing.T) {
	for name, src := range map[string]string{
		"block":   "-----BEGIN PRIVATE KEY-----\n" + fakeBody() + "\n-----END PRIVATE KEY-----\n",
		"escaped": `k = "-----BEGIN RSA PRIVATE KEY-----\n` + fakeBody() + `\n-----END RSA PRIVATE KEY-----"`,
		"crlf":    "-----BEGIN EC PRIVATE KEY-----\r\n" + fakeBody() + "\r\n",
	} {
		found := false
		for _, f := range scanContent("k.txt", []byte(src)) {
			found = found || f.RuleID == "ZS-SEC-005"
		}
		if !found {
			t.Errorf("%s: PEM with body not reported", name)
		}
	}
}

func TestPublishedExample_QualityTier(t *testing.T) {
	for _, k := range publishedExampleKeys {
		line := `k = "` + k + `"`
		for _, f := range scanContent("a.py", []byte(line)) {
			if f.RuleID == "ZS-SEC-001" || f.RuleID == "ZS-SEC-002" || f.RuleID == "ZS-SEC-007" || f.RuleID == "ZS-SEC-008" {
				if f.Tier != core.TierQuality || f.Metadata["secret_kind"] != "published-example" {
					t.Errorf("%s: tier=%q meta=%v, want quality/published-example", k, f.Tier, f.Metadata)
				}
			}
		}
	}
	fs := scanContent("a.py", []byte(`k = "AKIAIOSFODNN7EXAMPLE"`))
	if len(fs) != 1 || fs[0].Tier != core.TierQuality {
		t.Fatalf("AWS doc key must be reported once, quality tier: %+v", fs)
	}
	// A non-documentation key keeps the default tier and no secret_kind.
	fs = scanContent("a.py", []byte(`k = "AKIAQ7XM4ZP2LK9TRW3B"`))
	if len(fs) != 1 || !fs[0].Tier.IsDefault() || fs[0].Metadata["secret_kind"] != "" {
		t.Fatalf("real-shaped key must stay default tier: %+v", fs)
	}
}

func TestDotenv_EnvSuffixNotReported(t *testing.T) {
	if fs := scanContent(".env", []byte("API_KEY_ENV=production_value_here\n")); len(fs) != 0 {
		t.Errorf("_ENV-suffixed key reported: %+v", fs)
	}
	if fs := scanContent(".env", []byte("API_KEY=production_value_here\n")); len(fs) != 1 {
		t.Errorf("plain API_KEY must still be reported, got %d", len(fs))
	}
}
