package taint

import "testing"

func TestSafeFullMatchRegexp(t *testing.T) {
	cases := []struct {
		re   string
		want bool
	}{
		{`[a-z0-9-]*`, true},
		{`[a-z0-9-]+`, true},
		{`^[a-zA-Z_]{3,20}$`, true},
		{`\w+`, true},
		{`\d{4}`, true},
		{`abc[0-9]?`, true},
		{`.*`, false},
		{`.+`, false},
		{`[a-z.]+`, false},
		{`[^a-z]+`, false},
		{`[a-z0-9 ]+`, false},
		{`\S+`, false},
		{`(a|b)+`, false},
		{`[a-z]+@[a-z]+`, false},
		{`[a-z]+\.`, false},
		{`[a-z]{`, false},
		{``, false},
		{`^$`, false},
	}
	for _, c := range cases {
		if got := safeFullMatchRegexp(c.re); got != c.want {
			t.Errorf("safeFullMatchRegexp(%q) = %v, want %v", c.re, got, c.want)
		}
	}
}

func TestAnnotationClears(t *testing.T) {
	cases := []struct {
		entry string
		want  bool
	}{
		{`Pattern(regexp = "[a-z0-9-]*", message = "lowercase only")`, true},
		{`Pattern(regexp="[a-z]+")`, true},
		{`Pattern(regexp = ".*")`, false},
		{`Pattern(message = "x", regexp = "[a-z]+")`, true},
		{`Pattern(regexp = "[a-z]+"x")`, false}, // unreadable: trailing junk after the closing quote
		{`Pattern`, false},
		{`Min(1)`, true},
		{`Max(value = 10)`, true},
		{`Digits(integer = 3, fraction = 0)`, true},
		{`Positive`, true},
		{`Negative`, true},
		{`Size(max = 10)`, false},
		{`Size(min = 3, max = 20)`, false},
		{`NotNull`, false},
		{`NotBlank`, false},
		{`Email`, false},
		{`Length(max = 5)`, false},
		{`Valid`, false},
	}
	for _, c := range cases {
		name, args := splitAnnotation(c.entry)
		if got := annotationClears(name, args); got != c.want {
			t.Errorf("annotationClears(%q) = %v, want %v", c.entry, got, c.want)
		}
	}
}

func TestSafeSchema(t *testing.T) {
	cases := []struct {
		expr string
		want bool
	}{
		{`z.number()`, true},
		{`z.number().int().min(1).max(99)`, true},
		{`z.coerce.number().int()`, true},
		{`z.enum(["a", "b"])`, true},
		{`z.enum(["a", "b"]).optional()`, true},
		{`z.nativeEnum(Role)`, true},
		{`z.literal("x")`, true},
		{`z.string().regex(/^[a-z0-9-]+$/)`, true},
		{`z.string().min(1).regex(/^[a-z0-9-]+$/).max(20)`, true},
		{`z.string()`, false},
		{`z.string().min(1).max(40)`, false},
		{`z.string().email()`, false},
		{`z.string().regex(/.*/)`, false},
		{`z.string().regex(/[a-z]+/)`, false}, // unanchored: test() matches a substring
		{`z.string().regex(/^[a-z]+$/m)`, false},
		{`z.string().regex(/^[a-z]+$/).transform(x => x + "'")`, false},
		{`z.number().transform(String)`, false},
		{`z.enum(NAMES)`, false},
		{`z.object({ id: z.number() })`, false},
		{`z.array(z.number())`, false},
		{`z.any()`, false},
		{`Joi.number().integer()`, true},
		{`Joi.string().alphanum()`, true},
		{`Joi.string().pattern(/^[a-z]+$/)`, true},
		{`Joi.string()`, false},
		{`Joi.object({ id: Joi.number() })`, false},
		{`foo.number()`, false},
	}
	for _, c := range cases {
		if got := safeSchema(c.expr); got != c.want {
			t.Errorf("safeSchema(%q) = %v, want %v", c.expr, got, c.want)
		}
	}
}

func TestQuoteEscapeRHS(t *testing.T) {
	cases := []struct {
		rhs  string
		want bool
	}{
		{`s.replace("'", "''")`, true},
		{`s.replaceAll("'", "''")`, true},
		{`action.replace('\'', '"')`, true},
		{`action.replace("'", "\"")`, true},
		{`action.replace("'", "")`, true},
		{`s.replace("-", "_")`, false},
		{`s.replace("'", "\\'")`, false}, // backslash escaping is not quote doubling
		{`s.replace("'", "x")`, false},
		{`s.trim().replace("'", "''")`, false},
		{`s.replace("'", "''").trim()`, false},
	}
	for _, c := range cases {
		if got := quoteEscapeRHS.MatchString(c.rhs); got != c.want {
			t.Errorf("quoteEscapeRHS(%q) = %v, want %v", c.rhs, got, c.want)
		}
	}
}
