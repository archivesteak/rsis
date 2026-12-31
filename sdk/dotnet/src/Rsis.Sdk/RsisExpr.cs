using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Rsis.Sdk;

internal sealed class RsisExprJsonConverter : JsonConverter<RsisExpr>
{
    public override RsisExpr Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var node = JsonNode.Parse(ref reader) as JsonObject
            ?? throw new JsonException("Expected JSON object for RsisExpr.");
        return RsisExpr.FromRawJson(node);
    }

    public override void Write(Utf8JsonWriter writer, RsisExpr value, JsonSerializerOptions options)
    {
        value.ToJsonObject().WriteTo(writer, options);
    }
}

/// <summary>
/// Path expression wrapper that automatically converts strings containing <c>$</c>
/// to RSIS template expressions while keeping explicit <see cref="RsisExpr"/> values untouched.
/// </summary>
public readonly struct RsisPath
{
    private readonly RsisExpr? _expr;

    private RsisPath(RsisExpr expr)
    {
        _expr = expr;
    }

    /// <summary>Gets the underlying RSIS expression.</summary>
    public RsisExpr Expr => _expr ?? RsisExpr.Null;

    /// <summary>Implicitly converts a string (or <c>null</c>) to an <see cref="RsisPath"/> via <see cref="RsisExpr.Path(string)"/>.</summary>
    public static implicit operator RsisPath(string? value) =>
        new(value is null ? RsisExpr.Null : RsisExpr.Path(value));

    /// <summary>Implicitly converts an explicit <see cref="RsisExpr"/> to an <see cref="RsisPath"/> without altering it.</summary>
    public static implicit operator RsisPath(RsisExpr? expr) =>
        new(expr ?? RsisExpr.Null);

    /// <summary>Implicitly converts an <see cref="RsisPath"/> back to its underlying <see cref="RsisExpr"/>.</summary>
    public static implicit operator RsisExpr(RsisPath path) => path.Expr;

    /// <summary>Serializes the underlying expression into a deep-cloned <see cref="JsonObject"/>.</summary>
    public JsonObject ToJsonObject() => Expr.ToJsonObject();

    /// <inheritdoc />
    public override string ToString() => Expr.ToString();
}

/// <summary>
/// Strongly-typed RSIS VM expression AST node with C# operator overloading and implicit conversions.
/// </summary>
/// <remarks>
/// Because <c>==</c> and <c>!=</c> construct AST equality expressions, use <c>is null</c> / <c>is not null</c>
/// for C# reference null checks. Logical AND / OR use <c>&amp;</c> and <c>|</c>.
/// </remarks>
[JsonConverter(typeof(RsisExprJsonConverter))]
public sealed class RsisExpr
{
    private readonly JsonObject _node;

    private RsisExpr(JsonObject node)
    {
        _node = node;
    }

    internal static RsisExpr FromRawJson(JsonObject node) => new((JsonObject)node.DeepClone());

    /// <summary>Serializes this expression into a deep-cloned <see cref="JsonObject"/>.</summary>
    public JsonObject ToJsonObject() => (JsonObject)_node.DeepClone();

    /// <summary>Serializes this expression to its canonical JSON string.</summary>
    public string ToJson(bool indented = false) =>
        _node.ToJsonString(new JsonSerializerOptions { WriteIndented = indented });

    // ------------------------------------------------------------------
    // Implicit conversions
    // ------------------------------------------------------------------

    /// <summary>Implicitly converts a string (or <c>null</c>) to an <see cref="RsisExpr"/>.</summary>
    public static implicit operator RsisExpr(string? value) => value is null ? Null : Str(value);

    /// <summary>Implicitly converts a 32-bit integer to an <see cref="RsisExpr"/>.</summary>
    public static implicit operator RsisExpr(int value) => Int(value);

    /// <summary>Implicitly converts a 64-bit integer to an <see cref="RsisExpr"/>.</summary>
    public static implicit operator RsisExpr(long value) => Int(value);

    /// <summary>Implicitly converts a boolean to an <see cref="RsisExpr"/>.</summary>
    public static implicit operator RsisExpr(bool value) => Bool(value);

    // ------------------------------------------------------------------
    // Static constructors
    // ------------------------------------------------------------------

    /// <summary>VM <c>null</c> literal expression.</summary>
    public static RsisExpr Null => new(new JsonObject { ["type"] = "null" });

    /// <summary>String literal expression.</summary>
    public static RsisExpr Str(string value) =>
        new(new JsonObject { ["type"] = "str", ["value"] = value ?? string.Empty });

    /// <summary>64-bit signed integer literal expression.</summary>
    public static RsisExpr Int(long value) =>
        new(new JsonObject { ["type"] = "int", ["value"] = value });

    /// <summary>Boolean literal expression.</summary>
    public static RsisExpr Bool(bool value) =>
        new(new JsonObject { ["type"] = "bool", ["value"] = value });

    /// <summary>Template string expression supporting RSIS variable/folder expansion (e.g. <c>$INSTDIR\app.exe</c>).</summary>
    public static RsisExpr Template(string value) =>
        new(new JsonObject { ["type"] = "template", ["value"] = value ?? string.Empty });

    /// <summary>Path expression helper: emits a <c>template</c> expression if <paramref name="value"/> contains <c>$</c>, otherwise a literal <c>str</c> expression.</summary>
    public static RsisExpr Path(string value) => value.Contains('$') ? Template(value) : Str(value);

    /// <summary>User or global VM variable reference.</summary>
    public static RsisExpr Var(string name) =>
        new(new JsonObject { ["type"] = "var", ["name"] = name ?? throw new ArgumentNullException(nameof(name)) });

    /// <summary>Built-in RSIS VM variable reference.</summary>
    public static RsisExpr Builtin(BuiltinVar id) =>
        new(new JsonObject { ["type"] = "builtin", ["id"] = RsisEnumMaps.ToWire(RsisEnumMaps.BuiltinVarMap, id) });

    /// <summary>Windows known shell folder reference.</summary>
    public static RsisExpr KnownFolder(KnownFolder id) =>
        new(new JsonObject { ["type"] = "knownFolder", ["id"] = RsisEnumMaps.ToWire(RsisEnumMaps.KnownFolderMap, id) });

    /// <summary>Localized language string reference.</summary>
    public static RsisExpr LangStr(string name) =>
        new(new JsonObject { ["type"] = "langStr", ["name"] = name ?? throw new ArgumentNullException(nameof(name)) });

    /// <summary>List literal expression.</summary>
    public static RsisExpr List(params RsisExpr[] items) => List((IEnumerable<RsisExpr>)items);

    /// <summary>List literal expression from a sequence.</summary>
    public static RsisExpr List(IEnumerable<RsisExpr> items)
    {
        var arr = new JsonArray();
        foreach (var item in items)
        {
            arr.Add(Safe(item).ToJsonObject());
        }
        return new RsisExpr(new JsonObject { ["type"] = "list", ["items"] = arr });
    }

    /// <summary>Map literal expression from key/value pairs.</summary>
    public static RsisExpr Map(IDictionary<string, RsisExpr> entries)
    {
        var obj = new JsonObject();
        foreach (var (k, v) in entries)
        {
            obj[k] = Safe(v).ToJsonObject();
        }
        return new RsisExpr(new JsonObject { ["type"] = "map", ["entries"] = obj });
    }

    /// <summary>Map literal expression from tuples.</summary>
    public static RsisExpr Map(params (string Key, RsisExpr Value)[] entries)
    {
        var obj = new JsonObject();
        foreach (var (k, v) in entries)
        {
            obj[k] = Safe(v).ToJsonObject();
        }
        return new RsisExpr(new JsonObject { ["type"] = "map", ["entries"] = obj });
    }

    /// <summary>Calls a VM function as an expression.</summary>
    public static RsisExpr Call(string func, params RsisExpr[] args) =>
        new(new JsonObject
        {
            ["type"] = "call",
            ["func"] = func ?? throw new ArgumentNullException(nameof(func)),
            ["args"] = ToArgArray(args),
        });

    /// <summary>Returns <c>true</c> if running with administrator privileges.</summary>
    public static RsisExpr IsAdmin() => new(new JsonObject { ["type"] = "isAdmin" });

    /// <summary>Returns <c>true</c> if running under WOW64.</summary>
    public static RsisExpr IsWow64() => new(new JsonObject { ["type"] = "isWow64" });

    /// <summary>Queries a Windows version field.</summary>
    public static RsisExpr WinVer(WinVerField field) =>
        new(new JsonObject { ["type"] = "getWinVer", ["field"] = RsisEnumMaps.ToWire(RsisEnumMaps.WinVerFieldMap, field) });

    /// <summary>Queries the formatted Windows OS version string.</summary>
    public static RsisExpr OsVersion() => new(new JsonObject { ["type"] = "getOsVersion" });

    /// <summary>Checks whether a file exists.</summary>
    public static RsisExpr FileExists(RsisPath path) =>
        new(new JsonObject { ["type"] = "fileExists", ["path"] = path.ToJsonObject() });

    /// <summary>Checks whether a directory exists.</summary>
    public static RsisExpr DirExists(RsisPath path) =>
        new(new JsonObject { ["type"] = "dirExists", ["path"] = path.ToJsonObject() });

    /// <summary>Returns the size of a file in bytes.</summary>
    public static RsisExpr FileSize(RsisPath path) =>
        new(new JsonObject { ["type"] = "getFileSize", ["path"] = path.ToJsonObject() });

    /// <summary>Resolves a path to its full (or 8.3 short) path.</summary>
    public static RsisExpr FullPath(RsisPath path, bool shortName = false) =>
        new(new JsonObject
        {
            ["type"] = "getFullPath",
            ["path"] = path.ToJsonObject(),
            ["shortName"] = shortName,
        });

    /// <summary>Reads a UTF-8 text file into a string.</summary>
    public static RsisExpr ReadTextFile(RsisPath path) =>
        new(new JsonObject { ["type"] = "readTextFile", ["path"] = path.ToJsonObject() });

    /// <summary>Lists entries inside a directory.</summary>
    public static RsisExpr ReadDir(RsisPath path) =>
        new(new JsonObject { ["type"] = "readDir", ["path"] = path.ToJsonObject() });

    /// <summary>Reads an environment variable value.</summary>
    public static RsisExpr GetEnv(RsisExpr name) =>
        new(new JsonObject { ["type"] = "getEnv", ["name"] = Safe(name).ToJsonObject() });

    /// <summary>Expands <c>%VAR%</c> references in an input string.</summary>
    public static RsisExpr ExpandEnv(RsisExpr input) =>
        new(new JsonObject { ["type"] = "expandEnv", ["input"] = Safe(input).ToJsonObject() });

    /// <summary>Reads a registry string value.</summary>
    public static RsisExpr RegReadStr(RegRoot root, RsisExpr subkey, RsisExpr name) =>
        new(new JsonObject
        {
            ["type"] = "regRead",
            ["root"] = RsisEnumMaps.ToWire(RsisEnumMaps.RegRootMap, root),
            ["subkey"] = Safe(subkey).ToJsonObject(),
            ["name"] = Safe(name).ToJsonObject(),
            ["asDword"] = false,
        });

    /// <summary>Reads a registry DWORD value.</summary>
    public static RsisExpr RegReadDword(RegRoot root, RsisExpr subkey, RsisExpr name) =>
        new(new JsonObject
        {
            ["type"] = "regRead",
            ["root"] = RsisEnumMaps.ToWire(RsisEnumMaps.RegRootMap, root),
            ["subkey"] = Safe(subkey).ToJsonObject(),
            ["name"] = Safe(name).ToJsonObject(),
            ["asDword"] = true,
        });

    /// <summary>Reads a value from an INI file.</summary>
    public static RsisExpr IniRead(RsisPath file, RsisExpr section, RsisExpr key) =>
        new(new JsonObject
        {
            ["type"] = "iniRead",
            ["file"] = file.ToJsonObject(),
            ["section"] = Safe(section).ToJsonObject(),
            ["key"] = Safe(key).ToJsonObject(),
        });

    /// <summary>Returns <c>true</c> if a process matching <paramref name="name"/> is running.</summary>
    public static RsisExpr ProcessRunning(RsisExpr name) =>
        new(new JsonObject { ["type"] = "processRunning", ["name"] = Safe(name).ToJsonObject() });

    /// <summary>Reads the current value of a native custom UI control.</summary>
    public static RsisExpr UiGetControl(RsisExpr id) =>
        new(new JsonObject { ["type"] = "uiGetControl", ["id"] = Safe(id).ToJsonObject() });

    /// <summary>Queries UI control state using a raw <c>UiControlState</c> action opcode.</summary>
    public static RsisExpr UiControlState(RsisExpr target, byte action, params RsisExpr[] args) =>
        new(new JsonObject
        {
            ["type"] = "uiControlState",
            ["target"] = Safe(target).ToJsonObject(),
            ["action"] = action,
            ["args"] = ToArgArray(args),
        });

    /// <summary>Reads the checked state of a checkbox/radio control (action 2).</summary>
    public static RsisExpr UiGetState(RsisExpr target) => UiControlState(target, 2);

    /// <summary>Reads the selected index/value of a list/combo control (action 7).</summary>
    public static RsisExpr UiGetSelection(RsisExpr target) => UiControlState(target, 7);

    /// <summary>Reads the text of a UI control (action 9).</summary>
    public static RsisExpr UiGetText(RsisExpr target) => UiControlState(target, 9);

    /// <summary>Sends a Win32 window message to a control and returns its result.</summary>
    public static RsisExpr UiSendMessage(RsisExpr target, RsisExpr msg, RsisExpr wParam, RsisExpr lParam) =>
        new(new JsonObject
        {
            ["type"] = "uiSendMessage",
            ["target"] = Safe(target).ToJsonObject(),
            ["msg"] = Safe(msg).ToJsonObject(),
            ["wParam"] = Safe(wParam).ToJsonObject(),
            ["lParam"] = Safe(lParam).ToJsonObject(),
        });

    /// <summary>Verifies an Authenticode signature on a PE file.</summary>
    public static RsisExpr VerifySignature(
        RsisPath path,
        bool matchSelf = false,
        IEnumerable<RsisExpr>? spkiSha256 = null,
        IEnumerable<RsisExpr>? thumbprints = null,
        bool requireTimestamp = false)
    {
        var spkiArr = new JsonArray();
        if (spkiSha256 is not null)
        {
            foreach (var item in spkiSha256) spkiArr.Add(Safe(item).ToJsonObject());
        }

        var thumbArr = new JsonArray();
        if (thumbprints is not null)
        {
            foreach (var item in thumbprints) thumbArr.Add(Safe(item).ToJsonObject());
        }

        return new RsisExpr(new JsonObject
        {
            ["type"] = "verifySignature",
            ["path"] = path.ToJsonObject(),
            ["matchSelf"] = matchSelf,
            ["spkiSha256"] = spkiArr,
            ["thumbprints"] = thumbArr,
            ["requireTimestamp"] = requireTimestamp,
        });
    }

    /// <summary>Gets the SHA-256 hash of a file signer's SPKI public key.</summary>
    public static RsisExpr SignerSpki(RsisPath path) =>
        new(new JsonObject { ["type"] = "getSignerPublicKeyHash", ["path"] = path.ToJsonObject() });

    /// <summary>Gets the signer certificate thumbprint of a file.</summary>
    public static RsisExpr SignerThumbprint(RsisPath path) =>
        new(new JsonObject { ["type"] = "getSignerThumbprint", ["path"] = path.ToJsonObject() });

    /// <summary>Gets the RSIS installer identity embedded in an executable.</summary>
    public static RsisExpr InstallerIdentity(RsisPath path) =>
        new(new JsonObject { ["type"] = "getInstallerIdentity", ["path"] = path.ToJsonObject() });

    /// <summary>
    /// Encodes a canvas numeric value according to the RSIS float-as-string rule:
    /// whole numbers become <c>int</c>, fractional finite floats become <c>str</c>.
    /// </summary>
    public static RsisExpr CanvasNumber(double value)
    {
        if (!double.IsFinite(value))
        {
            throw new ArgumentOutOfRangeException(nameof(value), value, "Canvas numeric value must be finite.");
        }
        if (value == Math.Truncate(value) && value >= -9223372036854775808.0 && value < 9223372036854775808.0)
        {
            return Int((long)value);
        }
        return Str(value.ToString("R", CultureInfo.InvariantCulture));
    }

    // ------------------------------------------------------------------
    // C# operators
    // ------------------------------------------------------------------

    /// <summary>Logical negation (<c>not</c>).</summary>
    public static RsisExpr operator !(RsisExpr expr) => Unary("not", expr);

    /// <summary>Arithmetic negation (<c>neg</c>).</summary>
    public static RsisExpr operator -(RsisExpr expr) => Unary("neg", expr);

    /// <summary>Bitwise complement (<c>bitNot</c>).</summary>
    public static RsisExpr operator ~(RsisExpr expr) => Unary("bitNot", expr);

    /// <summary>Equality (<c>eq</c>).</summary>
    public static RsisExpr operator ==(RsisExpr lhs, RsisExpr rhs) => Binary("eq", lhs, rhs);

    /// <summary>Inequality (<c>ne</c>).</summary>
    public static RsisExpr operator !=(RsisExpr lhs, RsisExpr rhs) => Binary("ne", lhs, rhs);

    /// <summary>Less than (<c>lt</c>).</summary>
    public static RsisExpr operator <(RsisExpr lhs, RsisExpr rhs) => Binary("lt", lhs, rhs);

    /// <summary>Less than or equal (<c>le</c>).</summary>
    public static RsisExpr operator <=(RsisExpr lhs, RsisExpr rhs) => Binary("le", lhs, rhs);

    /// <summary>Greater than (<c>gt</c>).</summary>
    public static RsisExpr operator >(RsisExpr lhs, RsisExpr rhs) => Binary("gt", lhs, rhs);

    /// <summary>Greater than or equal (<c>ge</c>).</summary>
    public static RsisExpr operator >=(RsisExpr lhs, RsisExpr rhs) => Binary("ge", lhs, rhs);

    /// <summary>
    /// 64-bit integer addition (<c>add</c>). Throws <see cref="InvalidOperationException"/> if either
    /// operand is a string literal or known string expression; use <see cref="Concat(RsisExpr)"/> or
    /// <see cref="Template(string)"/> for string concatenation.
    /// </summary>
    public static RsisExpr operator +(RsisExpr lhs, RsisExpr rhs)
    {
        GuardNumericAdd(lhs, rhs);
        return Binary("add", lhs, rhs);
    }

    /// <summary>Guards against accidental string concatenation via <c>+</c> on an <see cref="RsisExpr"/>.</summary>
    public static RsisExpr operator +(RsisExpr lhs, string rhs) =>
        throw CreateStringAddException();

    /// <summary>Guards against accidental string concatenation via <c>+</c> on an <see cref="RsisExpr"/>.</summary>
    public static RsisExpr operator +(string lhs, RsisExpr rhs) =>
        throw CreateStringAddException();

    /// <summary>Subtraction (<c>sub</c>).</summary>
    public static RsisExpr operator -(RsisExpr lhs, RsisExpr rhs) => Binary("sub", lhs, rhs);

    /// <summary>Multiplication (<c>mul</c>).</summary>
    public static RsisExpr operator *(RsisExpr lhs, RsisExpr rhs) => Binary("mul", lhs, rhs);

    /// <summary>Division (<c>div</c>).</summary>
    public static RsisExpr operator /(RsisExpr lhs, RsisExpr rhs) => Binary("div", lhs, rhs);

    /// <summary>Modulo (<c>mod</c>).</summary>
    public static RsisExpr operator %(RsisExpr lhs, RsisExpr rhs) => Binary("mod", lhs, rhs);

    /// <summary>Logical AND (<c>and</c>).</summary>
    public static RsisExpr operator &(RsisExpr lhs, RsisExpr rhs) => Binary("and", lhs, rhs);

    /// <summary>Logical OR (<c>or</c>).</summary>
    public static RsisExpr operator |(RsisExpr lhs, RsisExpr rhs) => Binary("or", lhs, rhs);

    /// <summary>Index access expression (<c>target[index]</c>).</summary>
    public RsisExpr this[RsisExpr index] =>
        new(new JsonObject
        {
            ["type"] = "index",
            ["target"] = ToJsonObject(),
            ["index"] = Safe(index).ToJsonObject(),
        });

    // ------------------------------------------------------------------
    // Explicit unary / binary helpers
    // ------------------------------------------------------------------

    /// <summary>Converts this expression to an integer (<c>toInt</c>).</summary>
    public RsisExpr ToInt() => Unary("toInt", this);

    /// <summary>Converts this expression to a string (<c>toStr</c>).</summary>
    public RsisExpr ToStr() => Unary("toStr", this);

    /// <summary>Bitwise NOT (<c>bitNot</c>).</summary>
    public RsisExpr BitNot() => Unary("bitNot", this);

    /// <summary>Logical AND (<c>and</c>).</summary>
    public RsisExpr And(RsisExpr rhs) => Binary("and", this, rhs);

    /// <summary>Logical OR (<c>or</c>).</summary>
    public RsisExpr Or(RsisExpr rhs) => Binary("or", this, rhs);

    /// <summary>Bitwise AND (<c>bitAnd</c>).</summary>
    public RsisExpr BitAnd(RsisExpr rhs) => Binary("bitAnd", this, rhs);

    /// <summary>Bitwise OR (<c>bitOr</c>).</summary>
    public RsisExpr BitOr(RsisExpr rhs) => Binary("bitOr", this, rhs);

    /// <summary>Bitwise XOR (<c>bitXor</c>).</summary>
    public RsisExpr BitXor(RsisExpr rhs) => Binary("bitXor", this, rhs);

    /// <summary>Left bit shift (<c>shl</c>).</summary>
    public RsisExpr Shl(RsisExpr rhs) => Binary("shl", this, rhs);

    /// <summary>Arithmetic right bit shift (<c>sar</c>).</summary>
    public RsisExpr Sar(RsisExpr rhs) => Binary("sar", this, rhs);

    /// <summary>Logical right bit shift (<c>shr</c>).</summary>
    public RsisExpr Shr(RsisExpr rhs) => Binary("shr", this, rhs);

    /// <summary>Explicit 64-bit integer addition (<c>add</c>).</summary>
    public RsisExpr Add(RsisExpr rhs) => Binary("add", this, rhs);

    /// <summary>Type-strict equality (<c>strictEq</c>).</summary>
    public RsisExpr StrictEq(RsisExpr rhs) => Binary("strictEq", this, rhs);

    /// <summary>Type-strict inequality (<c>strictNe</c>).</summary>
    public RsisExpr StrictNe(RsisExpr rhs) => Binary("strictNe", this, rhs);

    /// <summary>Case-sensitive string equality (<c>strEq</c>).</summary>
    public RsisExpr StrEq(RsisExpr rhs) => Binary("strEq", this, rhs);

    /// <summary>Case-sensitive string inequality (<c>strNe</c>).</summary>
    public RsisExpr StrNe(RsisExpr rhs) => Binary("strNe", this, rhs);

    /// <summary>Case-insensitive string equality (<c>strEqCi</c>).</summary>
    public RsisExpr StrEqCi(RsisExpr rhs) => Binary("strEqCi", this, rhs);

    /// <summary>Case-insensitive string inequality (<c>strNeCi</c>).</summary>
    public RsisExpr StrNeCi(RsisExpr rhs) => Binary("strNeCi", this, rhs);

    /// <summary>String concatenation (<c>concat</c>).</summary>
    public RsisExpr Concat(RsisExpr rhs) => Binary("concat", this, rhs);

    /// <summary>Concatenates one or more expressions left-to-right using <c>concat</c>.</summary>
    public static RsisExpr Concat(params RsisExpr[] parts)
    {
        if (parts is null || parts.Length == 0) return Str(string.Empty);
        var acc = Safe(parts[0]);
        for (int i = 1; i < parts.Length; i++)
        {
            acc = Binary("concat", acc, parts[i]);
        }
        return acc;
    }

    // ------------------------------------------------------------------
    // String & list / map operations
    // ------------------------------------------------------------------

    /// <summary>String length (<c>strOp: len</c>).</summary>
    public RsisExpr Len() => StrOp("len", this);

    /// <summary>String slice (<c>strOp: slice</c>).</summary>
    public RsisExpr Slice(RsisExpr start, RsisExpr? end = null) =>
        end is null ? StrOp("slice", this, start) : StrOp("slice", this, start, end);

    /// <summary>Lowercase string (<c>strOp: lower</c>).</summary>
    public RsisExpr Lower() => StrOp("lower", this);

    /// <summary>Uppercase string (<c>strOp: upper</c>).</summary>
    public RsisExpr Upper() => StrOp("upper", this);

    /// <summary>Trim whitespace (<c>strOp: trim</c>).</summary>
    public RsisExpr Trim() => StrOp("trim", this);

    /// <summary>Checks substring containment (<c>strOp: contains</c>).</summary>
    public RsisExpr Contains(RsisExpr needle) => StrOp("contains", this, needle);

    /// <summary>Checks string prefix (<c>strOp: startsWith</c>).</summary>
    public RsisExpr StartsWith(RsisExpr prefix) => StrOp("startsWith", this, prefix);

    /// <summary>Checks string suffix (<c>strOp: endsWith</c>).</summary>
    public RsisExpr EndsWith(RsisExpr suffix) => StrOp("endsWith", this, suffix);

    /// <summary>Replaces occurrences of <paramref name="from"/> with <paramref name="to"/> (<c>strOp: replace</c>).</summary>
    public RsisExpr Replace(RsisExpr from, RsisExpr to) => StrOp("replace", this, from, to);

    /// <summary>Splits a string by <paramref name="separator"/> (<c>strOp: split</c>).</summary>
    public RsisExpr Split(RsisExpr separator) => StrOp("split", this, separator);

    /// <summary>Finds index of substring (<c>strOp: indexOf</c>).</summary>
    public RsisExpr IndexOf(RsisExpr needle) => StrOp("indexOf", this, needle);

    /// <summary>List length (<c>listOp: len</c>).</summary>
    public RsisExpr ListLen() => ListOp("len", this);

    /// <summary>Pushes an element onto a list (<c>listOp: push</c>).</summary>
    public RsisExpr Push(RsisExpr item) => ListOp("push", this, item);

    /// <summary>Pops an element from a list (<c>listOp: pop</c>).</summary>
    public RsisExpr Pop() => ListOp("pop", this);

    /// <summary>Joins list elements with <paramref name="separator"/> (<c>listOp: join</c>).</summary>
    public RsisExpr Join(RsisExpr separator) => ListOp("join", this, separator);

    /// <summary>Checks list containment (<c>listOp: contains</c>).</summary>
    public RsisExpr ListContains(RsisExpr item) => ListOp("contains", this, item);

    /// <summary>Returns keys of a map (<c>listOp: mapKeys</c>).</summary>
    public RsisExpr MapKeys() => ListOp("mapKeys", this);

    /// <summary>Checks whether a map contains <paramref name="key"/> (<c>listOp: mapHas</c>).</summary>
    public RsisExpr MapHas(RsisExpr key) => ListOp("mapHas", this, key);

    /// <summary>Deletes <paramref name="key"/> from a map (<c>listOp: mapDelete</c>).</summary>
    public RsisExpr MapDelete(RsisExpr key) => ListOp("mapDelete", this, key);

    /// <inheritdoc />
    public override bool Equals(object? obj) =>
        obj is RsisExpr other && _node.ToJsonString() == other._node.ToJsonString();

    /// <inheritdoc />
    public override int GetHashCode() => _node.ToJsonString().GetHashCode(StringComparison.Ordinal);

    /// <inheritdoc />
    public override string ToString() => ToJson();

    private static RsisExpr Safe(RsisExpr? expr) => expr ?? Null;

    private static InvalidOperationException CreateStringAddException() =>
        new("RsisExpr '+' performs 64-bit integer addition, not string concatenation. " +
            "Use .Concat(...) / RsisExpr.Concat(...) or RsisExpr.Template(...) for strings, " +
            "or .ToInt() / .Add(...) for explicit numeric addition.");

    private static bool IsStringNode(JsonObject node)
    {
        string? type = node["type"]?.GetValue<string>();
        if (type is "str" or "template" or "langStr" or "knownFolder" or "readTextFile"
            or "getEnv" or "expandEnv" or "iniRead" or "getOsVersion" or "uiGetControl"
            or "getFullPath" or "getSignerPublicKeyHash" or "getSignerThumbprint")
        {
            return true;
        }
        string? op = node["op"]?.GetValue<string>();
        if (type == "binary" && op == "concat") return true;
        if (type == "unary" && op == "toStr") return true;
        if (type == "strOp" && op is "lower" or "upper" or "trim" or "replace" or "slice") return true;
        if (type == "listOp" && op == "join") return true;
        if (type == "regRead")
        {
            var asDword = node["asDword"] ?? node["as_dword"];
            if (asDword is null || !asDword.GetValue<bool>()) return true;
        }
        return false;
    }

    private static void GuardNumericAdd(RsisExpr lhs, RsisExpr rhs)
    {
        if (IsStringNode(Safe(lhs)._node) || IsStringNode(Safe(rhs)._node))
        {
            throw CreateStringAddException();
        }
    }

    private static JsonArray ToArgArray(IEnumerable<RsisExpr> args)
    {
        var arr = new JsonArray();
        foreach (var arg in args) arr.Add(Safe(arg).ToJsonObject());
        return arr;
    }

    private static RsisExpr Unary(string op, RsisExpr expr) =>
        new(new JsonObject
        {
            ["type"] = "unary",
            ["op"] = op,
            ["expr"] = Safe(expr).ToJsonObject(),
        });

    private static RsisExpr Binary(string op, RsisExpr lhs, RsisExpr rhs) =>
        new(new JsonObject
        {
            ["type"] = "binary",
            ["op"] = op,
            ["lhs"] = Safe(lhs).ToJsonObject(),
            ["rhs"] = Safe(rhs).ToJsonObject(),
        });

    private static RsisExpr StrOp(string op, params RsisExpr[] args) =>
        new(new JsonObject
        {
            ["type"] = "strOp",
            ["op"] = op,
            ["args"] = ToArgArray(args),
        });

    private static RsisExpr ListOp(string op, params RsisExpr[] args) =>
        new(new JsonObject
        {
            ["type"] = "listOp",
            ["op"] = op,
            ["args"] = ToArgArray(args),
        });
}
