//go:build cgo

package taint_test

import (
	"os"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/analyzer/taint"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/fwdetect"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
	javap "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/java"
	jsp "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/parser/javascript"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/symboltable"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

func javaResult(t *testing.T, src string) (taint.Result, *ir.IRFile) {
	t.Helper()
	f, _, err := javap.NewIRBuilder().Build("M.java", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return taint.BuildContextWithOptions(f, symboltable.NewBuilder().Build(f), nil, taint.Options{}), f
}

func jsResult(t *testing.T, src string) taint.Result {
	t.Helper()
	f, _, err := jsp.NewIRBuilder().Build("m.js", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return taint.BuildContextWithOptions(f, symboltable.NewBuilder().Build(f), nil, taint.Options{})
}

const dtoSrc = `
import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
enum Plan { FREE, PRO }
class Form {
  @Size(max = 10) @Pattern(regexp = "[a-z0-9-]*") private String username;
  @Size(max = 10) private String nick;
  @Pattern(regexp = ".*") private String loose;
  private Plan plan;
  public String getUsername() { return username; }
  public String getNick() { return nick; }
  public String getLoose() { return loose; }
  public Plan getPlan() { return plan; }
}
class C {
  @PostMapping("/a")
  String a(@Valid Form form, BindingResult errors) {
    if (errors.hasErrors()) { return "x"; }
    return form.getUsername() + form.getNick();
  }
}
`

func TestCleanMembers_ValidatedDTO(t *testing.T) {
	r, _ := javaResult(t, dtoSrc)
	cm := r.CleanMembers["form"]
	if cm == nil {
		t.Fatalf("no CleanMembers for form: %v", r.CleanMembers)
	}
	for _, want := range []string{"username", "()getUsername", "plan", "()getPlan"} {
		if !cm[want] {
			t.Errorf("member %q not clean: %v", want, cm)
		}
	}
	for _, not := range []string{"nick", "()getNick", "loose", "()getLoose"} {
		if cm[not] {
			t.Errorf("member %q must stay tainted (@Size never clears, .* is no pattern): %v", not, cm)
		}
	}
	if !r.Tainted["form"] {
		t.Error("the DTO parameter itself stays tainted for every other use")
	}
}

func TestCleanMembers_Refusals(t *testing.T) {
	cases := map[string]string{
		"no @Valid":           `@PostMapping("/a") String a(Form form) { return form.getUsername(); }`,
		"not a handler":       `String a(@Valid Form form) { return form.getUsername(); }`,
		"errors never read":   `@PostMapping("/a") String a(@Valid Form form, BindingResult errors) { return form.getUsername(); }`,
		"rebound":             `@PostMapping("/a") String a(@Valid Form form) { form = other(); return form.getUsername(); }`,
		"mutated after bind":  `@PostMapping("/a") String a(@Valid Form form) { form.setUsername(x); return form.getUsername(); }`,
		"unknown type":        `@PostMapping("/a") String a(@Valid Other form) { return form.getUsername(); }`,
		"another decl lacks":  `@PostMapping("/a") String a(@Valid Form form) { return form.getUsername(); } String b(Form form) { return ""; }`,
	}
	for name, body := range cases {
		src := dtoSrc[:len(dtoSrc)-len("class C {\n  @PostMapping(\"/a\")\n  String a(@Valid Form form, BindingResult errors) {\n    if (errors.hasErrors()) { return \"x\"; }\n    return form.getUsername() + form.getNick();\n  }\n}\n")] + "class C {\n" + body + "\n}\n"
		r, _ := javaResult(t, src)
		if len(r.CleanMembers["form"]) != 0 {
			t.Errorf("%s: CleanMembers = %v, want none", name, r.CleanMembers)
		}
	}
	// With a checked BindingResult and no other declaration, the same shape is clean.
	ok := dtoSrc[:len(dtoSrc)-len("class C {\n  @PostMapping(\"/a\")\n  String a(@Valid Form form, BindingResult errors) {\n    if (errors.hasErrors()) { return \"x\"; }\n    return form.getUsername() + form.getNick();\n  }\n}\n")] + "class C {\n@PostMapping(\"/a\") String a(@Valid Form form) { return form.getUsername(); }\n}\n"
	if r, _ := javaResult(t, ok); len(r.CleanMembers["form"]) == 0 {
		t.Error("control: a validated handler with no BindingResult must be clean")
	}
}

func TestCleanMemberRead_ScopedToTheParameter(t *testing.T) {
	src := dtoSrc + `
class D {
  String b(javax.servlet.http.HttpServletRequest request) {
    Form form = new Form();
    form.setNick(request.getParameter("n"));
    return form.getUsername();
  }
}
`
	r, f := javaResult(t, src)
	var inD *ir.IRNode
	ir.Walk(f.Root, func(n *ir.IRNode) bool {
		if n.Kind == ir.NodeKindFunction {
			if name, _ := n.Attrs["function_name"].(string); name == "b" {
				inD = n
			}
		}
		return true
	})
	if inD == nil {
		t.Fatal("no function b")
	}
	for _, d := range ir.Descendants(inD) {
		if d.Kind == ir.NodeKindIdentifier && d.Text == "form" && taint.CleanMemberRead(d, r.CleanMembers) {
			t.Error("a local named form in another method must not borrow the handler's validation")
		}
	}
}

func TestParamLevelConstraint(t *testing.T) {
	cases := []struct {
		name, params string
		attrs        string
		wantTainted  bool
	}{
		{"safe pattern", `@RequestParam @Pattern(regexp = "[a-z0-9-]+") String slug`, `@GetMapping("/x")`, false},
		{"numeric string", `@RequestParam @Min(1) String slug`, `@GetMapping("/x")`, false},
		{"enum", `@RequestParam Plan slug`, `@GetMapping("/x")`, false},
		{"size only", `@RequestParam @Size(max = 10) String slug`, `@GetMapping("/x")`, true},
		{"loose pattern", `@RequestParam @Pattern(regexp = ".*") String slug`, `@GetMapping("/x")`, true},
		{"not a handler", `@Pattern(regexp = "[a-z]+") String slug`, ``, true},
		{"plain", `@RequestParam String slug`, `@GetMapping("/x")`, true},
	}
	for _, c := range cases {
		src := "enum Plan { FREE, PRO }\nclass C {\n  " + c.attrs + "\n  String f(" + c.params + ") { return slug; }\n}\n"
		r, _ := javaResult(t, src)
		if got := r.Tainted["slug"]; got != c.wantTainted {
			t.Errorf("%s: Tainted[slug] = %v, want %v", c.name, got, c.wantTainted)
		}
	}
	// A second declaration of the same name that is not constrained keeps the seed.
	src := "class C {\n  @GetMapping(\"/x\") String f(@RequestParam @Pattern(regexp = \"[a-z]+\") String slug) { return slug; }\n  String g(String slug) { return slug; }\n}\n"
	if r, _ := javaResult(t, src); !r.Tainted["slug"] {
		t.Error("a same-named unconstrained parameter elsewhere must keep the name tainted")
	}
}

func quoteSrc(concat string) string {
	return `
class Q {
  void f(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement) throws Exception {
    String action = request.getParameter("a");
    action = action.replace("'", "''");
    String q = ` + concat + `;
    statement.executeUpdate(q);
  }
}
`
}

func TestQuoteEscape_OnlyBetweenQuotes(t *testing.T) {
	in, _ := javaResult(t, quoteSrc(`"INSERT INTO t (a) VALUES ('" + action + "')"`))
	if in.Tainted["q"] {
		t.Error("a quote-escaped value between single quotes must not taint the query")
	}
	res, ok := in.Residual["q"]
	if !ok || !res.Except.Has(taint.KindSQL) || res.Except.Has(taint.KindShell) {
		t.Errorf("residual = %+v, want SQL-only", res)
	}
	for name, concat := range map[string]string{
		"number position": `"UPDATE t SET n = " + action`,
		"open quote":      `"INSERT INTO t (a) VALUES ('" + action`,
		"closing only":    `"x" + action + "')"`,
		"in a call":       `"INSERT INTO t (a) VALUES ('" + action.trim() + "')"`,
	} {
		out, _ := javaResult(t, quoteSrc(concat))
		if !out.Tainted["q"] {
			t.Errorf("%s: the query must stay tainted", name)
		}
	}
}

func TestQuoteEscape_NotWhenReassignedOrRacing(t *testing.T) {
	src := `
class Q {
  void f(javax.servlet.http.HttpServletRequest request, boolean c) {
    String action = request.getParameter("a");
    if (c) { action = action.replace("'", "''"); }
    String q = "INSERT INTO t (a) VALUES ('" + action + "')";
  }
  void g(javax.servlet.http.HttpServletRequest request) {
    String raw = request.getParameter("a");
    String esc = raw.replace("'", "''");
    String q = "INSERT INTO t (a, b) VALUES ('" + esc + "', '" + raw + "')";
  }
}
`
	r, _ := javaResult(t, src)
	if !r.Tainted["q"] {
		t.Error("a conditional escape, or an unescaped sibling value, must keep the query tainted")
	}
}

func TestSchemaEntries_PerFile(t *testing.T) {
	src := "import { z } from 'zod';\nconst idSchema = z.number();\nconst nameSchema = z.string();\nfunction f(req) {\n  const id = idSchema.parse(req.query.id);\n  const name = nameSchema.parse(req.query.name);\n  const n = z.number().parse(req.query.n);\n}\n"
	r := jsResult(t, src)
	if r.Tainted["id"] || r.Tainted["n"] {
		t.Errorf("number schemas must clear: id=%v n=%v", r.Tainted["id"], r.Tainted["n"])
	}
	if !r.Tainted["name"] {
		t.Error("a plain string schema must not clear")
	}
}

// solveJava extracts facts from named Java sources the way the scan driver
// does (with framework evidence) and solves them together.
func solveJava(t *testing.T, files map[string]string, order []string) (map[string]xfile.FileView, *xfile.ProjectIndex) {
	t.Helper()
	det := fwdetect.New(nil)
	var all []*xfile.FileFacts
	for _, name := range order {
		src := []byte(files[name])
		f, _, err := javap.NewIRBuilder().Build(name, src)
		if err != nil {
			t.Fatal(err)
		}
		d := det.Detect(name, f.Language, src)
		f.Frameworks, f.FrameworksMedium = fwdetect.HighHits(d), fwdetect.MediumHits(d)
		facts := taint.ExtractFacts(f, name, symboltable.NewBuilder().Build(f))
		facts.Finalize()
		all = append(all, facts)
	}
	idx := xfile.NewIndex("", all)
	return xfile.Solve(idx, xfile.ResolveAll(idx)), idx
}

func TestCrossFileDTO_SeedOfCallee(t *testing.T) {
	// The twin fixtures hold the shapes; this asserts the solved seeds.
	dir := "../../../benchmark/twins/java/xf-java-bean-validation-dto/"
	level := func(side string) xfile.Level {
		files := map[string]string{}
		var order []string
		for _, rel := range []string{"com/example/web/SignupController.java", "com/example/web/SignupForm.java", "com/example/service/AccountService.java"} {
			b, err := os.ReadFile(dir + side + "/" + rel)
			if err != nil {
				t.Fatal(err)
			}
			files[rel] = string(b)
			order = append(order, rel)
		}
		views, idx := solveJava(t, files, order)
		for _, ff := range idx.Files {
			for _, fn := range ff.Funcs {
				if fn.Name == "create" {
					seeds, ok := views[ff.Path].ParamSeeds(fn.Key)
					if !ok || len(seeds) != 1 {
						t.Fatalf("%s: seeds = %v ok=%v", side, seeds, ok)
					}
					return seeds[0].Level
				}
			}
		}
		t.Fatal("no create function")
		return xfile.Bottom
	}
	if got := level("safe"); got != xfile.Clean {
		t.Errorf("safe: username seed = %v, want Clean", got)
	}
	if got := level("vulnerable"); got != xfile.Strong {
		t.Errorf("vulnerable (@Size only): username seed = %v, want Strong", got)
	}
}
