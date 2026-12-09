//go:build cgo

package engine_test

import (
	"fmt"
	"testing"
)

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }

// These tests pin the match-level callee_pattern fix: before it, the pattern
// was silently dropped and each rule applied to every call in its file, so the
// same tainted value reaching an unrelated call (a logger, a URI constructor)
// produced a finding. One positive and one negative per affected rule.

func TestCalleePattern_ZSJAVA052_MVELEvalFires(t *testing.T) {
	idx := loadJavaRules(t)
	src := `class C { void m(javax.servlet.http.HttpServletRequest request) {
  MVEL.eval(request.getParameter("e"));
} }`
	if !hasRule(matchJavaSource(t, idx, src), "ZS-JAVA-052") {
		t.Error("expected ZS-JAVA-052 on MVEL.eval(request.getParameter(...))")
	}
}

func TestCalleePattern_ZSJAVA052_UnrelatedCallsSilent(t *testing.T) {
	idx := loadJavaRules(t)
	for _, call := range []string{"log.debug(lang)", "new java.net.URI(lang)", "System.out.println(lang)"} {
		src := `class C { void m(javax.servlet.http.HttpServletRequest request) {
  String lang = request.getParameter("lang");
  ` + call + `;
} }`
		if hasRule(matchJavaSource(t, idx, src), "ZS-JAVA-052") {
			t.Errorf("ZS-JAVA-052 must not fire on %s", call)
		}
	}
}

const zipJava = `import java.io.File;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
class C { void m(ZipInputStream zis, File dest) throws Exception {
  ZipEntry entry = zis.getNextEntry();
  %s;
} }`

func TestCalleePattern_ZSJAVA054_ZipEntryFileFires(t *testing.T) {
	idx := loadJavaRules(t)
	src := sprintf(zipJava, "File f = new File(dest, entry.getName())")
	if !hasRule(matchJavaSource(t, idx, src), "ZS-JAVA-054") {
		t.Error("expected ZS-JAVA-054 on new File(dest, entry.getName()) in a zip loop")
	}
}

func TestCalleePattern_ZSJAVA054_UnrelatedCallSilent(t *testing.T) {
	idx := loadJavaRules(t)
	for _, call := range []string{"System.out.println(entry.getName())", "log.info(entry.getName())"} {
		if hasRule(matchJavaSource(t, idx, sprintf(zipJava, call)), "ZS-JAVA-054") {
			t.Errorf("ZS-JAVA-054 must not fire on %s", call)
		}
	}
}

const zipGo = `package main

import (
	"archive/zip"
	"fmt"
	"path/filepath"
	"strings"
)

func extract(r *zip.Reader, dest string) {
	for _, f := range r.File {
		%s
	}
}
`

func TestCalleePattern_ZSGO050_FilepathJoinFires(t *testing.T) {
	idx := loadGoRules(t)
	src := sprintf(zipGo, "p := filepath.Join(dest, f.Name)\n\t\t_ = p\n\t\t_ = fmt.Sprint\n\t\t_ = strings.ToLower")
	if !hasRule(matchGoSource(t, idx, src), "ZS-GO-050") {
		t.Error("expected ZS-GO-050 on filepath.Join(dest, f.Name) in a zip loop")
	}
}

func TestCalleePattern_ZSGO050_UnrelatedCallSilent(t *testing.T) {
	idx := loadGoRules(t)
	src := sprintf(zipGo, "fmt.Println(f.Name)\n\t\t_ = strings.ToLower(f.Name)\n\t\t_ = filepath.Base")
	if hasRule(matchGoSource(t, idx, src), "ZS-GO-050") {
		t.Error("ZS-GO-050 must not fire on fmt.Println(f.Name) or strings.ToLower(f.Name)")
	}
}

const tmplGo = `package main

import (
	"fmt"
	"html/template"
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("t")
	%s
	_ = template.HTMLEscapeString
}
`

func TestCalleePattern_ZSGO051_TemplateParseFires(t *testing.T) {
	idx := loadGoRules(t)
	src := sprintf(tmplGo, `t, _ := template.New("x").Parse(q)
	_ = t.Execute(w, nil)
	_ = fmt.Sprint`)
	if !hasRule(matchGoSource(t, idx, src), "ZS-GO-051") {
		t.Error("expected ZS-GO-051 on template.New(...).Parse(<request data>)")
	}
}

func TestCalleePattern_ZSGO051_UnrelatedCallSilent(t *testing.T) {
	idx := loadGoRules(t)
	src := sprintf(tmplGo, `fmt.Println(q)
	t := template.Must(template.New("x").Parse("fixed"))
	_ = t.Execute(w, nil)`)
	if hasRule(matchGoSource(t, idx, src), "ZS-GO-051") {
		t.Error("ZS-GO-051 must not fire on fmt.Println(q) with a fixed template string")
	}
}

const ldapJS = "function find(client, req, cb) {\n  %s\n}\n"

const ldapSearch = "client.search('dc=example', { scope: 'sub', filter: `(uid=${req.query.u})` }, cb);"
const ldapOther = "db.lookup('dc=example', { scope: 'sub', filter: `(uid=${req.query.u})` }, cb);"

func TestCalleePattern_ZSJS188_SearchFires(t *testing.T) {
	idx := loadJSRules(t)
	if !hasRule(matchJSSource(t, idx, sprintf(ldapJS, ldapSearch)), "ZS-JS-188") {
		t.Error("expected ZS-JS-188 on client.search with an interpolated filter")
	}
}

func TestCalleePattern_ZSJS188_UnrelatedCallSilent(t *testing.T) {
	idx := loadJSRules(t)
	if hasRule(matchJSSource(t, idx, sprintf(ldapJS, ldapOther)), "ZS-JS-188") {
		t.Error("ZS-JS-188 must not fire on a call whose callee does not end in .search")
	}
}

func TestCalleePattern_ZSTS189_SearchFires(t *testing.T) {
	idx := loadTSRules(t)
	src := "function find(client: any, req: any, cb: any) {\n  " + ldapSearch + "\n}\n"
	if !hasRule(matchTSSource(t, idx, src), "ZS-TS-189") {
		t.Error("expected ZS-TS-189 on client.search with an interpolated filter")
	}
}

func TestCalleePattern_ZSTS189_UnrelatedCallSilent(t *testing.T) {
	idx := loadTSRules(t)
	src := "function find(client: any, req: any, cb: any) {\n  " + ldapOther + "\n}\n"
	if hasRule(matchTSSource(t, idx, src), "ZS-TS-189") {
		t.Error("ZS-TS-189 must not fire on a call whose callee does not end in .search")
	}
}

const zipJS = `const path = require('path');
function extract(zipfile, dest) {
  zipfile.on('entry', function (entry) {
    %s
  });
}
`

func TestCalleePattern_ZSJS190_PathJoinFires(t *testing.T) {
	idx := loadJSRules(t)
	if !hasRule(matchJSSource(t, idx, sprintf(zipJS, "const p = path.join(dest, entry.fileName);")), "ZS-JS-190") {
		t.Error("expected ZS-JS-190 on path.join(dest, entry.fileName)")
	}
}

func TestCalleePattern_ZSJS190_UnrelatedCallSilent(t *testing.T) {
	idx := loadJSRules(t)
	if hasRule(matchJSSource(t, idx, sprintf(zipJS, "console.log(entry.fileName); logger.info(entry.fileName);")), "ZS-JS-190") {
		t.Error("ZS-JS-190 must not fire on console.log(entry.fileName)")
	}
}

func TestCalleePattern_ZSTS191_PathJoinFires(t *testing.T) {
	idx := loadTSRules(t)
	src := sprintf(zipJS, "const p = path.join(dest, entry.fileName);")
	if !hasRule(matchTSSource(t, idx, src), "ZS-TS-191") {
		t.Error("expected ZS-TS-191 on path.join(dest, entry.fileName)")
	}
}

func TestCalleePattern_ZSTS191_UnrelatedCallSilent(t *testing.T) {
	idx := loadTSRules(t)
	src := sprintf(zipJS, "console.log(entry.fileName); logger.info(entry.fileName);")
	if hasRule(matchTSSource(t, idx, src), "ZS-TS-191") {
		t.Error("ZS-TS-191 must not fire on console.log(entry.fileName)")
	}
}
