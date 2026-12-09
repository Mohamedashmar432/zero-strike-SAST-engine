package xfile

import "github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/core"

// SchemaVersion is the on-disk version of FileFacts (summary cache); bump it
// whenever FileFacts or its extraction semantics change.
// 2: Class.Enum/CleanFields/Getters and Dep.Member (Phase 3 bean-validation guards).
const SchemaVersion = 2

// Dep is a value's symbolic origin inside one function, produced by extraction.
type Dep struct {
	Const  bool    `json:",omitempty"` // literal, constant table lookup, constant helper; other fields empty
	Source bool    `json:",omitempty"` // a real source pattern appears outside any sanitizer
	Weak   bool    `json:",omitempty"` // references a weak-only local (framework weak entry parameter)
	Params []int   `json:",omitempty"` // enclosing function parameter indices, sorted unique, outside sanitizers
	Calls  []int   `json:",omitempty"` // FileFacts.Calls indices whose result flows in, outside sanitizers
	San    *SanDep `json:",omitempty"` // the part that flows only through catalogue sanitizers
	// Member is set only on a call argument that is exactly a member read of
	// a validated DTO parameter (form.getUsername()). The solver treats the
	// argument as clean when that member provably carries a content constraint;
	// every other consumer of the Dep ignores it, so the fields above stay the
	// conservative answer.
	Member *MemberRead `json:",omitempty"`
}

// MemberRead is a read of one member of a validated parameter: Name is the
// getter ("getUsername") or the field name.
type MemberRead struct {
	Param int
	Name  string
}

// SanDep is the sanitizer-covered part of a Dep.
type SanDep struct {
	Kinds         uint16 // taint.SinkKindSet bit meaning, carried raw
	Source, Weak  bool   `json:",omitempty"`
	Params, Calls []int  `json:",omitempty"`
}

// CallSite is one call (or `new`) expression.
type CallSite struct {
	Key      string   // node location "sl:sc-el:ec" of the call node
	Func     int      // index of the enclosing FileFacts.Funcs entry, -1 = module level
	Callee   string   // call.Children[0] text, whitespace removed
	Recv     string   // Callee minus its last ".segment"; "" for a bare call
	RecvCall int      // index of the call that produces the receiver, -1 none
	Name     string   // last segment
	New      bool     `json:",omitempty"` // `new X(...)` (JS/TS/Java)
	Args     []Dep    `json:",omitempty"` // positional, in order
	KwNames  []string `json:",omitempty"` // Python keyword arguments, aligned with KwArgs
	KwArgs   []Dep    `json:",omitempty"`
	Spread   bool     `json:",omitempty"` // *args, **kw, ...spread present
	Line     int
}

// Binding is a name bound to a type expression and/or a producing call/param.
type Binding struct {
	Name, TypeExpr      string
	FromCall, FromParam int // -1 when absent
}

// Func is one function or method.
type Func struct {
	ID, Key, Name, Class              string   // ID "<relpath>::<Class.>name" (+ "/<arity>" for Java); Key = node location
	Params, ParamTypes, ParamDefaults []string `json:",omitempty"`
	Static, ClassMethod, Variadic     bool     `json:",omitempty"`
	Decorators                        []string `json:",omitempty"`
	Entry                             []Level  `json:",omitempty"` // per parameter: framework seeding (Strong/Weak) or Bottom
	Ret                               Dep
	RetType                           string    `json:",omitempty"` // set when every return is Cls(...) / new Cls(...) of one class
	Locals                            []Binding `json:",omitempty"`
	ThisFields                        []Binding `json:",omitempty"` // self.x = ... / this.x = ... in this function
	Line                              int
}

// Class is one class, interface or constructor-function-as-class.
type Class struct {
	ID, Key, Name     string
	Bases, Implements []string  `json:",omitempty"`
	Fields            []Binding `json:",omitempty"` // declared field types, TS ctor parameter properties, initialisers
	Methods           []int     `json:",omitempty"` // Funcs indices
	Interface         bool      `json:",omitempty"`
	// Java bean-validation facts: Enum marks an enum declaration; CleanFields
	// are the fields whose annotations constrain content (a safe @Pattern, a
	// numeric constraint); Getters are "getUsername|username" accessors.
	Enum        bool     `json:",omitempty"`
	CleanFields []string `json:",omitempty"`
	Getters     []string `json:",omitempty"`
	CtorFunc          bool      `json:",omitempty"` // JS constructor function treated as a class
}

// Import is one imported binding. Imported "" is the whole module, "*" a
// star/namespace import, "default" the default export.
type Import struct {
	Local, Imported, Source, Kind string
	Line                          int
}

// Export is one export. Name "=" means module.exports is Local.
type Export struct{ Name, Local, From string }

// FileFacts is everything extraction learned about one file.
type FileFacts struct {
	Path           string
	Lang           core.Language
	Package        string
	Imports        []Import   `json:",omitempty"`
	Exports        []Export   `json:",omitempty"`
	AllNames       []string   `json:",omitempty"`
	HasAll         bool       `json:",omitempty"`
	Classes        []Class    `json:",omitempty"`
	Funcs          []Func     `json:",omitempty"`
	Calls          []CallSite `json:",omitempty"`
	ModuleBindings []Binding  `json:",omitempty"`
	ValueRefs      []string   `json:",omitempty"` // sorted unique
	Dynamic        bool       `json:",omitempty"`
	HighFrameworks []string   `json:",omitempty"`
	Digest         string     `json:"-"` // set by Finalize
}
