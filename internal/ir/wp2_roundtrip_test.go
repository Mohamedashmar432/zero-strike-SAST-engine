package ir_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"
	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/ir"
)

// TestRoundTrip_Phase2Attrs checks every Phase 2 list attribute survives a
// JSON round trip as []string for each language (hand-built IR).
func TestRoundTrip_Phase2Attrs(t *testing.T) {
	keys := []string{"import_bindings", "all_names", "param_defaults", "exports", "implements", "field_types", "param_modifiers", "param_attr_args", "field_attrs", "field_getters"}
	want := []string{"a|b|c", "", "d"}
	for _, lang := range []core.Language{core.LangPython, core.LangJavaScript, core.LangTypeScript, core.LangJava} {
		attrs := map[string]any{}
		for _, k := range keys {
			attrs[k] = []string{"a|b|c", "", "d"}
		}
		root := &ir.IRNode{NodeID: "r", Kind: ir.NodeKindModule, Attrs: attrs}
		data, err := json.Marshal(ir.FlattenIR(&ir.IRFile{Language: lang, Path: "x", Root: root}))
		if err != nil {
			t.Fatal(err)
		}
		var flat []ir.SerialNode
		if err := json.Unmarshal(data, &flat); err != nil {
			t.Fatal(err)
		}
		got := ir.RebuildIR(flat, lang, "x")
		for _, k := range keys {
			v, ok := got.Root.Attrs[k].([]string)
			if !ok || !reflect.DeepEqual(v, want) {
				t.Errorf("%v %s = %#v", lang, k, got.Root.Attrs[k])
			}
		}
	}
	if ir.SchemaVersion != 5 {
		t.Errorf("SchemaVersion = %d, want 5", ir.SchemaVersion)
	}
}
