package rsis

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Expr represents a typed RSIS VM expression AST node.
// It serializes as an internally tagged JSON object with a "type" field.
type Expr struct {
	Type   string
	Fields map[string]any
	err    error
}

// Err returns any deferred construction error recorded on this expression (for example,
// passing NaN or Inf to FloatExpr).
func (e Expr) Err() error {
	return e.err
}

func makeExpr(typ string, fields map[string]any) Expr {
	if fields == nil {
		fields = map[string]any{}
	}
	return Expr{Type: typ, Fields: fields}
}

func (e Expr) MarshalJSON() ([]byte, error) {
	if e.err != nil {
		return nil, e.err
	}
	if e.Type == "" {
		return nil, fmt.Errorf("rsis: Expr has empty type")
	}
	m := make(map[string]any, len(e.Fields)+1)
	for k, v := range e.Fields {
		m[k] = v
	}
	m["type"] = e.Type
	return json.Marshal(m)
}

func (e *Expr) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	typVal, ok := raw["type"]
	if !ok {
		return fmt.Errorf("rsis: Expr missing \"type\" field")
	}
	typ, ok := typVal.(string)
	if !ok || typ == "" {
		return fmt.Errorf("rsis: Expr \"type\" must be a non-empty string")
	}
	delete(raw, "type")
	*e = Expr{Type: typ, Fields: raw}
	return nil
}

// --- Literals & References ---

// Null returns the VM null literal expression.
func Null() Expr {
	return makeExpr("null", nil)
}

// Bool returns a VM boolean literal expression.
func Bool(v bool) Expr {
	return makeExpr("bool", map[string]any{"value": v})
}

// Int returns a VM 64-bit signed integer literal expression.
func Int(v int64) Expr {
	return makeExpr("int", map[string]any{"value": v})
}

// TryFloatExpr encodes a finite float64 using the RSIS float-as-string rule:
// whole numbers encode as {"type":"int","value":N}; fractional finite floats
// encode as {"type":"str","value":"1.5"}. Non-finite values return an error.
func TryFloatExpr(f float64) (Expr, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return Expr{}, fmt.Errorf("rsis: non-finite float %v cannot be encoded as Expr", f)
	}
	if f == 0 {
		return Int(0), nil
	}
	const maxExact = 9007199254740992.0 // 2^53
	if math.Trunc(f) == f && f >= -maxExact && f <= maxExact {
		return Int(int64(f)), nil
	}
	return Str(strconv.FormatFloat(f, 'f', -1, 64)), nil
}

// FloatExpr encodes a finite float64 using the RSIS float-as-string rule.
// Non-finite values (NaN, +/-Inf) do NOT panic: they return an error-carrying
// Expr whose Err() is non-nil and whose MarshalJSON returns the error cleanly.
// Use TryFloatExpr when you want an immediate (Expr, error) return.
func FloatExpr(f float64) Expr {
	e, err := TryFloatExpr(f)
	if err != nil {
		return Expr{err: err}
	}
	return e
}

// Str returns a VM string literal expression.
func Str(v string) Expr {
	return makeExpr("str", map[string]any{"value": v})
}

// Template returns an interpolated template string expression (e.g. "$INSTDIR\\app.exe").
func Template(v string) Expr {
	return makeExpr("template", map[string]any{"value": v})
}

// Path returns a template expression when s contains "$", or a plain string
// literal expression otherwise. Use Str explicitly when a literal "$" must not
// be interpolated.
func Path(s string) Expr {
	if strings.Contains(s, "$") {
		return Template(s)
	}
	return Str(s)
}

// Var references a declared global or local VM variable by name.
func Var(name string) Expr {
	return makeExpr("var", map[string]any{"name": name})
}

// Builtin references a built-in VM variable.
func Builtin(id BuiltinVarID) Expr {
	return makeExpr("builtin", map[string]any{"id": id})
}

// KnownFolder references a Windows known folder path.
func KnownFolder(id KnownFolderID) Expr {
	return makeExpr("knownFolder", map[string]any{"id": id})
}

// LangStr references a localized language string by key name.
func LangStr(name string) Expr {
	return makeExpr("langStr", map[string]any{"name": name})
}

// List builds a VM list expression from item expressions.
func List(items ...Expr) Expr {
	if items == nil {
		items = []Expr{}
	}
	return makeExpr("list", map[string]any{"items": items})
}

// Map builds a VM map expression from key -> expression entries.
func Map(entries map[string]Expr) Expr {
	cp := make(map[string]Expr, len(entries))
	for k, v := range entries {
		cp[k] = v
	}
	return makeExpr("map", map[string]any{"entries": cp})
}

// Call invokes a named VM function as an expression.
func Call(funcName string, args ...Expr) Expr {
	if args == nil {
		args = []Expr{}
	}
	return makeExpr("call", map[string]any{"func": funcName, "args": args})
}

// --- Unary & Binary Combinators ---

// Unary constructs a unary operator expression.
func Unary(op UnaryOp, expr Expr) Expr {
	return makeExpr("unary", map[string]any{"op": op, "expr": expr})
}

func Not(expr Expr) Expr    { return Unary(UnaryNot, expr) }
func Neg(expr Expr) Expr    { return Unary(UnaryNeg, expr) }
func BitNot(expr Expr) Expr { return Unary(UnaryBitNot, expr) }
func ToInt(expr Expr) Expr  { return Unary(UnaryToInt, expr) }
func ToStr(expr Expr) Expr  { return Unary(UnaryToStr, expr) }

// Binary constructs a binary operator expression.
func Binary(op BinaryOp, lhs, rhs Expr) Expr {
	return makeExpr("binary", map[string]any{"op": op, "lhs": lhs, "rhs": rhs})
}

func Eq(lhs, rhs Expr) Expr       { return Binary(BinEq, lhs, rhs) }
func Ne(lhs, rhs Expr) Expr       { return Binary(BinNe, lhs, rhs) }
func StrictEq(lhs, rhs Expr) Expr { return Binary(BinStrictEq, lhs, rhs) }
func StrictNe(lhs, rhs Expr) Expr { return Binary(BinStrictNe, lhs, rhs) }
func Lt(lhs, rhs Expr) Expr       { return Binary(BinLt, lhs, rhs) }
func Le(lhs, rhs Expr) Expr      { return Binary(BinLe, lhs, rhs) }
func Gt(lhs, rhs Expr) Expr      { return Binary(BinGt, lhs, rhs) }
func Ge(lhs, rhs Expr) Expr      { return Binary(BinGe, lhs, rhs) }
func StrEq(lhs, rhs Expr) Expr   { return Binary(BinStrEq, lhs, rhs) }
func StrNe(lhs, rhs Expr) Expr   { return Binary(BinStrNe, lhs, rhs) }
func StrEqCI(lhs, rhs Expr) Expr { return Binary(BinStrEqCI, lhs, rhs) }
func StrNeCI(lhs, rhs Expr) Expr { return Binary(BinStrNeCI, lhs, rhs) }
func And(lhs, rhs Expr) Expr     { return Binary(BinAnd, lhs, rhs) }
func Or(lhs, rhs Expr) Expr      { return Binary(BinOr, lhs, rhs) }
func Add(lhs, rhs Expr) Expr     { return Binary(BinAdd, lhs, rhs) }
func Sub(lhs, rhs Expr) Expr     { return Binary(BinSub, lhs, rhs) }
func Mul(lhs, rhs Expr) Expr     { return Binary(BinMul, lhs, rhs) }
func Div(lhs, rhs Expr) Expr     { return Binary(BinDiv, lhs, rhs) }
func Mod(lhs, rhs Expr) Expr     { return Binary(BinMod, lhs, rhs) }
func BitAnd(lhs, rhs Expr) Expr  { return Binary(BinBitAnd, lhs, rhs) }
func BitOr(lhs, rhs Expr) Expr   { return Binary(BinBitOr, lhs, rhs) }
func BitXor(lhs, rhs Expr) Expr  { return Binary(BinBitXor, lhs, rhs) }
func Shl(lhs, rhs Expr) Expr     { return Binary(BinShl, lhs, rhs) }
func Sar(lhs, rhs Expr) Expr     { return Binary(BinSar, lhs, rhs) }
func Shr(lhs, rhs Expr) Expr     { return Binary(BinShr, lhs, rhs) }
func Concat(lhs, rhs Expr) Expr  { return Binary(BinConcat, lhs, rhs) }

// Index indexes into a list or map expression.
func Index(target, index Expr) Expr {
	return makeExpr("index", map[string]any{"target": target, "index": index})
}

// --- String & List/Map Operations ---

func StrOp(op StrOpKind, args ...Expr) Expr {
	if args == nil {
		args = []Expr{}
	}
	return makeExpr("strOp", map[string]any{"op": op, "args": args})
}

func StrLen(s Expr) Expr                    { return StrOp(StrOpLen, s) }
func StrSlice(s, start, end Expr) Expr      { return StrOp(StrOpSlice, s, start, end) }
func StrLower(s Expr) Expr                  { return StrOp(StrOpLower, s) }
func StrUpper(s Expr) Expr                  { return StrOp(StrOpUpper, s) }
func StrTrim(s Expr) Expr                   { return StrOp(StrOpTrim, s) }
func StrContains(s, substr Expr) Expr       { return StrOp(StrOpContains, s, substr) }
func StrStartsWith(s, prefix Expr) Expr     { return StrOp(StrOpStartsWith, s, prefix) }
func StrEndsWith(s, suffix Expr) Expr       { return StrOp(StrOpEndsWith, s, suffix) }
func StrReplace(s, old, replacement Expr) Expr { return StrOp(StrOpReplace, s, old, replacement) }
func StrSplit(s, sep Expr) Expr             { return StrOp(StrOpSplit, s, sep) }
func StrIndexOf(s, substr Expr) Expr        { return StrOp(StrOpIndexOf, s, substr) }

func ListOp(op ListOpKind, args ...Expr) Expr {
	if args == nil {
		args = []Expr{}
	}
	return makeExpr("listOp", map[string]any{"op": op, "args": args})
}

func ListLen(list Expr) Expr               { return ListOp(ListOpLen, list) }
func ListPush(list, item Expr) Expr        { return ListOp(ListOpPush, list, item) }
func ListPop(list Expr) Expr               { return ListOp(ListOpPop, list) }
func ListJoin(list, sep Expr) Expr         { return ListOp(ListOpJoin, list, sep) }
func ListContains(list, item Expr) Expr    { return ListOp(ListOpContains, list, item) }
func MapKeys(m Expr) Expr                  { return ListOp(ListOpMapKeys, m) }
func MapHas(m, key Expr) Expr              { return ListOp(ListOpMapHas, m, key) }
func MapDelete(m, key Expr) Expr           { return ListOp(ListOpMapDelete, m, key) }

// --- System, Filesystem, Registry, INI & Process Queries ---

func IsAdmin() Expr   { return makeExpr("isAdmin", nil) }
func IsWow64() Expr   { return makeExpr("isWow64", nil) }
func OSVersion() Expr { return makeExpr("getOsVersion", nil) }

func WinVer(field WinVerField) Expr {
	return makeExpr("getWinVer", map[string]any{"field": field})
}

func FileExists(path Expr) Expr {
	return makeExpr("fileExists", map[string]any{"path": path})
}

func DirExists(path Expr) Expr {
	return makeExpr("dirExists", map[string]any{"path": path})
}

func FileSize(path Expr) Expr {
	return makeExpr("getFileSize", map[string]any{"path": path})
}

func FullPath(path Expr, shortName ...bool) Expr {
	short := false
	if len(shortName) > 0 {
		short = shortName[0]
	}
	return makeExpr("getFullPath", map[string]any{
		"path":      path,
		"shortName": short,
	})
}

func ReadTextFile(path Expr) Expr {
	return makeExpr("readTextFile", map[string]any{"path": path})
}

func ReadDir(path Expr) Expr {
	return makeExpr("readDir", map[string]any{"path": path})
}

func GetEnv(name Expr) Expr {
	return makeExpr("getEnv", map[string]any{"name": name})
}

func ExpandEnv(input Expr) Expr {
	return makeExpr("expandEnv", map[string]any{"input": input})
}

func RegReadStr(root RegRoot, subkey, name Expr) Expr {
	return makeExpr("regRead", map[string]any{
		"root":    root,
		"subkey":  subkey,
		"name":    name,
		"asDword": false,
	})
}

func RegReadDword(root RegRoot, subkey, name Expr) Expr {
	return makeExpr("regRead", map[string]any{
		"root":    root,
		"subkey":  subkey,
		"name":    name,
		"asDword": true,
	})
}

func IniRead(file, section, key Expr) Expr {
	return makeExpr("iniRead", map[string]any{
		"file":    file,
		"section": section,
		"key":     key,
	})
}

func ProcessRunning(name Expr) Expr {
	return makeExpr("processRunning", map[string]any{"name": name})
}

// --- UI Expression Helpers ---

func UIGetControl(id Expr) Expr {
	return makeExpr("uiGetControl", map[string]any{"id": id})
}

func UIControlStateExpr(target Expr, action uint8, args ...Expr) Expr {
	if args == nil {
		args = []Expr{}
	}
	return makeExpr("uiControlState", map[string]any{
		"target": target,
		"action": action,
		"args":   args,
	})
}

func UIGetState(target Expr) Expr {
	return UIControlStateExpr(target, UIActionGetState)
}

func UIGetSelection(target Expr) Expr {
	return UIControlStateExpr(target, UIActionGetSelection)
}

func UIGetText(target Expr) Expr {
	return UIControlStateExpr(target, UIActionGetText)
}

func UISendMessage(target, msg, wParam, lParam Expr) Expr {
	return makeExpr("uiSendMessage", map[string]any{
		"target": target,
		"msg":    msg,
		"wParam": wParam,
		"lParam": lParam,
	})
}

// --- Code-Signing & Authenticode Verification ---

// VerifySignatureOptions configures Authenticode signature verification.
type VerifySignatureOptions struct {
	MatchSelf        bool
	SPKISHA256       []Expr
	Thumbprints      []Expr
	RequireTimestamp bool
}

func VerifySignature(path Expr, opts ...VerifySignatureOptions) Expr {
	var o VerifySignatureOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	spki := o.SPKISHA256
	if spki == nil {
		spki = []Expr{}
	}
	thumbs := o.Thumbprints
	if thumbs == nil {
		thumbs = []Expr{}
	}
	return makeExpr("verifySignature", map[string]any{
		"path":             path,
		"matchSelf":        o.MatchSelf,
		"spkiSha256":       spki,
		"thumbprints":      thumbs,
		"requireTimestamp": o.RequireTimestamp,
	})
}

func SignerSPKI(path Expr) Expr {
	return makeExpr("getSignerPublicKeyHash", map[string]any{"path": path})
}

func SignerThumbprint(path Expr) Expr {
	return makeExpr("getSignerThumbprint", map[string]any{"path": path})
}

func InstallerIdentity(path Expr) Expr {
	return makeExpr("getInstallerIdentity", map[string]any{"path": path})
}
