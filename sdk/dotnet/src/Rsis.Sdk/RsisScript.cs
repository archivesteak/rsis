using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Rsis.Sdk;

internal sealed class RsisStmtJsonConverter : JsonConverter<RsisStmt>
{
    public override RsisStmt Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var node = JsonNode.Parse(ref reader) as JsonObject
            ?? throw new JsonException("Expected JSON object for RsisStmt.");
        return RsisStmt.FromRawJson(node);
    }

    public override void Write(Utf8JsonWriter writer, RsisStmt value, JsonSerializerOptions options)
    {
        value.ToJsonObject().WriteTo(writer, options);
    }
}

/// <summary>Strongly-typed RSIS VM statement AST node.</summary>
[JsonConverter(typeof(RsisStmtJsonConverter))]
public sealed class RsisStmt
{
    private readonly JsonObject _node;

    private RsisStmt(JsonObject node) { _node = node; }

    internal static RsisStmt FromRawJson(JsonObject node) => new((JsonObject)node.DeepClone());

    /// <summary>Serializes this statement to a deep-cloned <see cref="JsonObject"/>.</summary>
    public JsonObject ToJsonObject() => (JsonObject)_node.DeepClone();

    /// <summary>Serializes this statement to JSON.</summary>
    public string ToJson(bool indented = false) =>
        _node.ToJsonString(new JsonSerializerOptions { WriteIndented = indented });

    /// <inheritdoc />
    public override string ToString() => ToJson();
}

/// <summary>Portable <c>$script</c> block compiled by the shared RSIS script engine.</summary>
public sealed class ScriptBlock
{
    /// <summary>Parameterless constructor for JSON deserialization.</summary>
    [JsonConstructor]
    public ScriptBlock()
    {
        Code = string.Empty;
    }

    /// <summary>Creates a new portable script block.</summary>
    /// <param name="code">Script source (bare body, arrow function, function expression, or method shorthand).</param>
    /// <param name="bindings">Optional compile-time constant bindings.</param>
    /// <param name="parameters">Optional runtime parameter names.</param>
    public ScriptBlock(
        string code,
        IDictionary<string, object?>? bindings = null,
        IEnumerable<string>? parameters = null)
    {
        Code = code ?? throw new ArgumentNullException(nameof(code));
        if (bindings is not null)
        {
            Bindings = new Dictionary<string, object?>(bindings, StringComparer.Ordinal);
        }
        if (parameters is not null)
        {
            Params = [.. parameters];
        }
    }

    /// <summary>JavaScript/TypeScript-subset script source.</summary>
    [JsonPropertyName("$script")]
    public string Code { get; set; }

    /// <summary>Optional runtime parameter names.</summary>
    [JsonPropertyName("params")]
    public List<string>? Params { get; set; }

    /// <summary>Optional compile-time constant bindings.</summary>
    [JsonPropertyName("bindings")]
    public Dictionary<string, object?>? Bindings { get; set; }

    /// <summary>Creates a <see cref="ScriptBlock"/> from code and optional bindings.</summary>
    public static ScriptBlock Create(
        string code,
        IDictionary<string, object?>? bindings = null,
        IEnumerable<string>? parameters = null) => new(code, bindings, parameters);
}

internal sealed class FunctionRegistry
{
    private readonly List<SpecFunction> _functions;
    private readonly HashSet<string> _usedNames = new(StringComparer.Ordinal);
    private int _counter;

    public FunctionRegistry(List<SpecFunction> target)
    {
        _functions = target;
    }

    private static string FoldAscii(string name)
    {
        Span<char> buf = name.Length <= 64 ? stackalloc char[name.Length] : new char[name.Length];
        for (int i = 0; i < name.Length; i++)
        {
            char c = name[i];
            buf[i] = c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;
        }
        return new string(buf);
    }

    public void TrackExisting(string name) => _usedNames.Add(FoldAscii(name));

    public string NextName(string prefix)
    {
        string sanitized = Sanitize(prefix);
        while (true)
        {
            _counter++;
            string candidate = $"__{sanitized}_{_counter}";
            if (_usedNames.Add(FoldAscii(candidate)))
            {
                return candidate;
            }
        }
    }

    public string RegisterGenerated(string prefix, Action<ScriptBuilder> configure, IEnumerable<string>? parameters = null)
    {
        string name = NextName(prefix);
        var builder = new ScriptBuilder(this);
        configure(builder);
        var fn = new SpecFunction
        {
            Name = name,
            Params = parameters is not null ? [.. parameters] : [],
            Body = builder.ToScriptOrStmts(),
        };
        _functions.Add(fn);
        return name;
    }

    public string RegisterGeneratedScript(string prefix, ScriptBlock script)
    {
        string name = NextName(prefix);
        _functions.Add(new SpecFunction
        {
            Name = name,
            Params = script.Params is not null ? [.. script.Params] : [],
            Body = ScriptOrStmts.FromScript(new ScriptBlock(script.Code, script.Bindings, null)),
        });
        return name;
    }

    public void RegisterNamed(string name, IEnumerable<string> parameters, ScriptOrStmts body)
    {
        if (!_usedNames.Add(FoldAscii(name)))
        {
            throw new ArgumentException($"Duplicate RSIS function name '{name}' (function names are ASCII case-insensitive).", nameof(name));
        }
        _functions.Add(new SpecFunction
        {
            Name = name,
            Params = [.. parameters],
            Body = body,
        });
    }

    private static string Sanitize(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "fn";
        Span<char> buf = raw.Length <= 64 ? stackalloc char[raw.Length] : new char[raw.Length];
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            buf[i] = char.IsAsciiLetterOrDigit(c) || c == '_' ? c : '_';
        }
        return new string(buf);
    }
}

/// <summary>Fluent builder for Direct2D <c>uiCanvas</c> drawing commands (opcodes <c>0..=9</c>).</summary>
/// <remarks>
/// Honors the RSIS float-as-string rule: whole finite numbers encode as <c>int</c>, fractional finite floats
/// encode as <c>str</c>.
/// </remarks>
public sealed class CanvasBuilder
{
    private readonly RsisExpr _target;
    private readonly Action<RsisStmt> _emit;

    internal CanvasBuilder(RsisExpr target, Action<RsisStmt> emit)
    {
        _target = target;
        _emit = emit;
    }

    /// <summary>Clears the canvas with a solid color (op 0).</summary>
    public CanvasBuilder Clear(uint color, double alpha = 1.0) =>
        Emit(0, RsisExpr.Int(color), RsisExpr.CanvasNumber(alpha));

    /// <summary>Clears the canvas with dynamic color/alpha expressions (op 0).</summary>
    public CanvasBuilder Clear(RsisExpr color, RsisExpr? alpha = null) =>
        Emit(0, color, alpha ?? RsisExpr.Int(1));

    /// <summary>Draws a filled (optionally rounded) rectangle (op 1).</summary>
    public CanvasBuilder FillRect(
        double x, double y, double width, double height,
        uint color, double radius = 0, double alpha = 1.0) =>
        Emit(1,
            RsisExpr.CanvasNumber(x), RsisExpr.CanvasNumber(y),
            RsisExpr.CanvasNumber(width), RsisExpr.CanvasNumber(height),
            RsisExpr.Int(color), RsisExpr.CanvasNumber(radius), RsisExpr.CanvasNumber(alpha));

    /// <summary>Draws a stroked (optionally rounded) rectangle (op 2).</summary>
    public CanvasBuilder StrokeRect(
        double x, double y, double width, double height,
        uint color, double strokeWidth = 1.0, double radius = 0, double alpha = 1.0) =>
        Emit(2,
            RsisExpr.CanvasNumber(x), RsisExpr.CanvasNumber(y),
            RsisExpr.CanvasNumber(width), RsisExpr.CanvasNumber(height),
            RsisExpr.Int(color), RsisExpr.CanvasNumber(strokeWidth),
            RsisExpr.CanvasNumber(radius), RsisExpr.CanvasNumber(alpha));

    /// <summary>Fills a rectangle with a linear gradient (op 3).</summary>
    public CanvasBuilder FillGradient(
        double x, double y, double width, double height,
        uint fromColor, uint toColor, double angleDeg = 0, double radius = 0) =>
        Emit(3,
            RsisExpr.CanvasNumber(x), RsisExpr.CanvasNumber(y),
            RsisExpr.CanvasNumber(width), RsisExpr.CanvasNumber(height),
            RsisExpr.Int(fromColor), RsisExpr.Int(toColor),
            RsisExpr.CanvasNumber(angleDeg), RsisExpr.CanvasNumber(radius));

    /// <summary>Draws a filled circle (op 4).</summary>
    public CanvasBuilder FillCircle(double cx, double cy, double r, uint color, double alpha = 1.0) =>
        Emit(4,
            RsisExpr.CanvasNumber(cx), RsisExpr.CanvasNumber(cy),
            RsisExpr.CanvasNumber(r), RsisExpr.Int(color), RsisExpr.CanvasNumber(alpha));

    /// <summary>Draws a stroked circle (op 5).</summary>
    public CanvasBuilder StrokeCircle(
        double cx, double cy, double r, uint color, double strokeWidth = 1.0, double alpha = 1.0) =>
        Emit(5,
            RsisExpr.CanvasNumber(cx), RsisExpr.CanvasNumber(cy),
            RsisExpr.CanvasNumber(r), RsisExpr.Int(color),
            RsisExpr.CanvasNumber(strokeWidth), RsisExpr.CanvasNumber(alpha));

    /// <summary>Draws a line segment (op 6).</summary>
    public CanvasBuilder DrawLine(
        double x1, double y1, double x2, double y2,
        uint color, double strokeWidth = 1.0, double alpha = 1.0) =>
        Emit(6,
            RsisExpr.CanvasNumber(x1), RsisExpr.CanvasNumber(y1),
            RsisExpr.CanvasNumber(x2), RsisExpr.CanvasNumber(y2),
            RsisExpr.Int(color), RsisExpr.CanvasNumber(strokeWidth), RsisExpr.CanvasNumber(alpha));

    /// <summary>Draws text inside the given box (op 7).</summary>
    public CanvasBuilder DrawText(
        RsisExpr text, double x, double y, double width, double height,
        uint color, double fontSize = 14, bool bold = false,
        string fontName = "Segoe UI", string align = "left") =>
        Emit(7,
            text,
            RsisExpr.CanvasNumber(x), RsisExpr.CanvasNumber(y),
            RsisExpr.CanvasNumber(width), RsisExpr.CanvasNumber(height),
            RsisExpr.Int(color), RsisExpr.CanvasNumber(fontSize),
            RsisExpr.Bool(bold), RsisExpr.Str(fontName), RsisExpr.Str(align));

    /// <summary>Draws an image/resource scaled into the given box (op 8).</summary>
    public CanvasBuilder DrawImage(
        RsisExpr src, double x, double y, double width, double height, double opacity = 1.0) =>
        Emit(8,
            src,
            RsisExpr.CanvasNumber(x), RsisExpr.CanvasNumber(y),
            RsisExpr.CanvasNumber(width), RsisExpr.CanvasNumber(height),
            RsisExpr.CanvasNumber(opacity));

    /// <summary>Flushes queued drawing operations to the canvas surface (op 9).</summary>
    public CanvasBuilder Flush() => Emit(9);

    private CanvasBuilder Emit(byte op, params RsisExpr[] args)
    {
        var arr = new JsonArray();
        foreach (var arg in args) arr.Add(arg.ToJsonObject());
        _emit(RsisStmt.FromRawJson(new JsonObject
        {
            ["type"] = "uiCanvas",
            ["target"] = _target.ToJsonObject(),
            ["op"] = op,
            ["args"] = arr,
        }));
        return this;
    }
}

/// <summary>Fluent builder for RSIS VM statement sequences and portable <c>$script</c> blocks.</summary>
public sealed class ScriptBuilder
{
    private readonly List<RsisStmt> _stmts = [];
    private readonly FunctionRegistry _registry;
    private ScriptBlock? _singleScript;

    /// <summary>Creates a standalone script builder.</summary>
    public ScriptBuilder() : this(new FunctionRegistry([])) { }

    internal ScriptBuilder(FunctionRegistry registry)
    {
        _registry = registry;
    }

    internal ScriptBlock? SingleScript => _singleScript;

    /// <summary>Returns the built statement list.</summary>
    public IReadOnlyList<RsisStmt> Build()
    {
        FlushSingleScriptIfNeeded();
        return _stmts;
    }

    internal ScriptOrStmts ToScriptOrStmts()
    {
        if (_stmts.Count == 0 && _singleScript is not null)
        {
            return ScriptOrStmts.FromScript(_singleScript);
        }
        FlushSingleScriptIfNeeded();
        return ScriptOrStmts.FromStatements(_stmts);
    }

    internal CallbackAction ToCallbackAction()
    {
        if (_stmts.Count == 0 && _singleScript is not null)
        {
            return CallbackAction.FromScript(_singleScript);
        }
        FlushSingleScriptIfNeeded();
        return CallbackAction.FromStatements(_stmts);
    }

    /// <summary>Appends a raw typed statement.</summary>
    public ScriptBuilder Raw(RsisStmt stmt)
    {
        FlushSingleScriptIfNeeded();
        _stmts.Add(stmt ?? throw new ArgumentNullException(nameof(stmt)));
        return this;
    }

    /// <summary>Embeds a portable <c>$script</c> block (JS/TS subset compiled by RSIS).</summary>
    public ScriptBuilder ScriptBlock(
        string code,
        IDictionary<string, object?>? bindings = null,
        IEnumerable<string>? parameters = null)
    {
        var block = new ScriptBlock(code, bindings, parameters);
        if (_stmts.Count == 0 && _singleScript is null)
        {
            _singleScript = block;
            return this;
        }
        FlushSingleScriptIfNeeded();
        string fnName = _registry.RegisterGeneratedScript("script", block);
        return Call(fnName);
    }

    private void FlushSingleScriptIfNeeded()
    {
        if (_singleScript is null) return;
        var block = _singleScript;
        _singleScript = null;
        string fnName = _registry.RegisterGeneratedScript("script", block);
        _stmts.Add(RsisStmt.FromRawJson(new JsonObject
        {
            ["type"] = "expr",
            ["expr"] = RsisExpr.Call(fnName).ToJsonObject(),
        }));
    }

    private ScriptBuilder Add(JsonObject obj)
    {
        FlushSingleScriptIfNeeded();
        _stmts.Add(RsisStmt.FromRawJson(obj));
        return this;
    }

    private List<RsisStmt> CaptureChild(Action<ScriptBuilder> configure)
    {
        var child = new ScriptBuilder(_registry);
        configure(child);
        return [.. child.Build()];
    }

    private static JsonArray StmtsToJson(IEnumerable<RsisStmt> stmts)
    {
        var arr = new JsonArray();
        foreach (var s in stmts) arr.Add(s.ToJsonObject());
        return arr;
    }

    private static JsonArray ExprsToJson(IEnumerable<RsisExpr> exprs)
    {
        var arr = new JsonArray();
        foreach (var e in exprs) arr.Add(e.ToJsonObject());
        return arr;
    }

    // ------------------------------------------------------------------
    // Variables, expressions, and control flow
    // ------------------------------------------------------------------

    /// <summary>Declares and initializes a local variable (<c>let</c>).</summary>
    public ScriptBuilder Let(string name, RsisExpr value) => Add(new JsonObject
    {
        ["type"] = "let",
        ["name"] = name,
        ["value"] = value.ToJsonObject(),
    });

    /// <summary>Assigns a variable (<c>set</c>).</summary>
    public ScriptBuilder Set(string name, RsisExpr value) => Add(new JsonObject
    {
        ["type"] = "set",
        ["name"] = name,
        ["value"] = value.ToJsonObject(),
    });

    /// <summary>Evaluates an expression statement (<c>expr</c>).</summary>
    public ScriptBuilder Expr(RsisExpr expr) => Add(new JsonObject
    {
        ["type"] = "expr",
        ["expr"] = expr.ToJsonObject(),
    });

    /// <summary>Calls a VM function as a statement.</summary>
    public ScriptBuilder Call(string func, params RsisExpr[] args) =>
        Expr(RsisExpr.Call(func, args));

    /// <summary>Conditional branch (<c>if</c>).</summary>
    public ScriptBuilder If(RsisExpr cond, Action<ScriptBuilder> thenBody) => Add(new JsonObject
    {
        ["type"] = "if",
        ["cond"] = cond.ToJsonObject(),
        ["thenBody"] = StmtsToJson(CaptureChild(thenBody)),
        ["elseBody"] = new JsonArray(),
    });

    /// <summary>Conditional branch with else block (<c>if</c> / <c>else</c>).</summary>
    public ScriptBuilder IfElse(RsisExpr cond, Action<ScriptBuilder> thenBody, Action<ScriptBuilder> elseBody) => Add(new JsonObject
    {
        ["type"] = "if",
        ["cond"] = cond.ToJsonObject(),
        ["thenBody"] = StmtsToJson(CaptureChild(thenBody)),
        ["elseBody"] = StmtsToJson(CaptureChild(elseBody)),
    });

    /// <summary>Iterates over a list expression (<c>forEach</c>).</summary>
    public ScriptBuilder ForEach(string itemVar, RsisExpr iterable, Action<ScriptBuilder> body) => Add(new JsonObject
    {
        ["type"] = "forEach",
        ["itemVar"] = itemVar,
        ["iterable"] = iterable.ToJsonObject(),
        ["body"] = StmtsToJson(CaptureChild(body)),
    });

    /// <summary>Repeats while <paramref name="cond"/> holds (<c>while</c>).</summary>
    public ScriptBuilder While(RsisExpr cond, Action<ScriptBuilder> body) => Add(new JsonObject
    {
        ["type"] = "while",
        ["cond"] = cond.ToJsonObject(),
        ["body"] = StmtsToJson(CaptureChild(body)),
    });

    /// <summary>Executes a try/catch block (<c>try</c>).</summary>
    public ScriptBuilder TryCatch(
        Action<ScriptBuilder> tryBody,
        Action<ScriptBuilder> catchBody,
        string? catchVar = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "try",
            ["tryBody"] = StmtsToJson(CaptureChild(tryBody)),
            ["catchBody"] = StmtsToJson(CaptureChild(catchBody)),
        };
        if (catchVar is not null) obj["catchVar"] = catchVar;
        return Add(obj);
    }

    /// <summary>Throws a VM error (<c>throw</c>).</summary>
    public ScriptBuilder Throw(RsisExpr value) => Add(new JsonObject
    {
        ["type"] = "throw",
        ["value"] = value.ToJsonObject(),
    });

    /// <summary>Returns from the current function (<c>return</c>).</summary>
    public ScriptBuilder Return(RsisExpr? value = null)
    {
        var obj = new JsonObject { ["type"] = "return" };
        if (value is not null) obj["value"] = value.ToJsonObject();
        return Add(obj);
    }

    /// <summary>Breaks out of the enclosing loop (<c>break</c>).</summary>
    public ScriptBuilder Break() => Add(new JsonObject { ["type"] = "break" });

    /// <summary>Continues the enclosing loop (<c>continue</c>).</summary>
    public ScriptBuilder Continue() => Add(new JsonObject { ["type"] = "continue" });

    /// <summary>Aborts installation/uninstallation with an optional message (<c>abort</c>).</summary>
    public ScriptBuilder Abort(RsisExpr? message = null)
    {
        var obj = new JsonObject { ["type"] = "abort" };
        if (message is not null) obj["message"] = message.ToJsonObject();
        return Add(obj);
    }

    /// <summary>Quits immediately (<c>quit</c>).</summary>
    public ScriptBuilder Quit() => Add(new JsonObject { ["type"] = "quit" });

    /// <summary>Requests a system reboot (<c>reboot</c>).</summary>
    public ScriptBuilder Reboot() => Add(new JsonObject { ["type"] = "reboot" });

    /// <summary>Asserts that <paramref name="cond"/> is true (<c>assert</c>).</summary>
    public ScriptBuilder Assert(RsisExpr cond, RsisExpr message) => Add(new JsonObject
    {
        ["type"] = "assert",
        ["cond"] = cond.ToJsonObject(),
        ["message"] = message.ToJsonObject(),
    });

    /// <summary>Pauses execution for <paramref name="ms"/> milliseconds (<c>sleep</c>).</summary>
    public ScriptBuilder Sleep(RsisExpr ms) => Add(new JsonObject
    {
        ["type"] = "sleep",
        ["ms"] = ms.ToJsonObject(),
    });

    /// <summary>Writes the uninstaller executable (<c>writeUninstaller</c>).</summary>
    public ScriptBuilder WriteUninstaller(RsisPath path) => Add(new JsonObject
    {
        ["type"] = "writeUninstaller",
        ["path"] = path.ToJsonObject(),
    });

    // ------------------------------------------------------------------
    // Filesystem
    // ------------------------------------------------------------------

    /// <summary>Sets the current output directory (<c>$OUTDIR</c>).</summary>
    public ScriptBuilder SetOutDir(RsisPath path) => Add(new JsonObject
    {
        ["type"] = "setOutDir",
        ["path"] = path.ToJsonObject(),
    });

    /// <summary>Creates a directory recursively (<c>createDir</c>).</summary>
    public ScriptBuilder CreateDir(RsisPath path) => Add(new JsonObject
    {
        ["type"] = "createDir",
        ["path"] = path.ToJsonObject(),
    });

    /// <summary>Extracts a packaged file asset (<c>extractFile</c>).</summary>
    public ScriptBuilder ExtractFile(
        string source,
        RsisPath dest,
        OverwriteMode overwrite = OverwriteMode.On,
        bool reserve = false,
        bool noCompress = false) => Add(new JsonObject
    {
        ["type"] = "extractFile",
        ["source"] = source,
        ["dest"] = dest.ToJsonObject(),
        ["overwrite"] = RsisEnumMaps.ToWire(RsisEnumMaps.OverwriteModeMap, overwrite),
        ["reserve"] = reserve,
        ["noCompress"] = noCompress,
    });

    /// <summary>Deletes a file (<c>deleteFile</c>).</summary>
    public ScriptBuilder DeleteFile(RsisPath path, bool rebootOk = false) => Add(new JsonObject
    {
        ["type"] = "deleteFile",
        ["path"] = path.ToJsonObject(),
        ["rebootOk"] = rebootOk,
    });

    /// <summary>Removes a directory (<c>rmDir</c>).</summary>
    public ScriptBuilder RmDir(RsisPath path, bool recursive = false, bool rebootOk = false) => Add(new JsonObject
    {
        ["type"] = "rmDir",
        ["path"] = path.ToJsonObject(),
        ["recursive"] = recursive,
        ["rebootOk"] = rebootOk,
    });

    /// <summary>Renames or moves a file or directory (<c>rename</c>).</summary>
    public ScriptBuilder Rename(RsisPath source, RsisPath dest, bool rebootOk = false) => Add(new JsonObject
    {
        ["type"] = "rename",
        ["source"] = source.ToJsonObject(),
        ["dest"] = dest.ToJsonObject(),
        ["rebootOk"] = rebootOk,
    });

    /// <summary>Copies files (<c>copyFiles</c>).</summary>
    public ScriptBuilder CopyFiles(RsisPath source, RsisPath dest, bool silent = false, bool filesOnly = false) => Add(new JsonObject
    {
        ["type"] = "copyFiles",
        ["source"] = source.ToJsonObject(),
        ["dest"] = dest.ToJsonObject(),
        ["silent"] = silent,
        ["filesOnly"] = filesOnly,
    });

    /// <summary>Sets Win32 file attributes (<c>setFileAttributes</c>).</summary>
    public ScriptBuilder SetFileAttributes(RsisPath path, uint attributes) => Add(new JsonObject
    {
        ["type"] = "setFileAttributes",
        ["path"] = path.ToJsonObject(),
        ["attributes"] = attributes,
    });

    /// <summary>Writes UTF-8 text to a file (<c>writeTextFile</c>).</summary>
    public ScriptBuilder WriteTextFile(RsisPath path, RsisExpr content) => Add(new JsonObject
    {
        ["type"] = "writeTextFile",
        ["path"] = path.ToJsonObject(),
        ["content"] = content.ToJsonObject(),
    });

    // ------------------------------------------------------------------
    // Registry
    // ------------------------------------------------------------------

    /// <summary>Writes a registry value (<c>regWrite</c>).</summary>
    public ScriptBuilder RegWrite(RegRoot root, RsisExpr subkey, RsisExpr name, RegValueKind kind, RsisExpr value) => Add(new JsonObject
    {
        ["type"] = "regWrite",
        ["root"] = RsisEnumMaps.ToWire(RsisEnumMaps.RegRootMap, root),
        ["subkey"] = subkey.ToJsonObject(),
        ["name"] = name.ToJsonObject(),
        ["kind"] = RsisEnumMaps.ToWire(RsisEnumMaps.RegValueKindMap, kind),
        ["value"] = value.ToJsonObject(),
    });

    /// <summary>Writes a <c>REG_SZ</c> registry string value.</summary>
    public ScriptBuilder RegWriteStr(RegRoot root, RsisExpr subkey, RsisExpr name, RsisExpr value) =>
        RegWrite(root, subkey, name, RegValueKind.Sz, value);

    /// <summary>Writes a <c>REG_DWORD</c> registry integer value.</summary>
    public ScriptBuilder RegWriteDword(RegRoot root, RsisExpr subkey, RsisExpr name, RsisExpr value) =>
        RegWrite(root, subkey, name, RegValueKind.Dword, value);

    /// <summary>Deletes a registry value (<c>regDeleteValue</c>).</summary>
    public ScriptBuilder RegDeleteValue(RegRoot root, RsisExpr subkey, RsisExpr name) => Add(new JsonObject
    {
        ["type"] = "regDeleteValue",
        ["root"] = RsisEnumMaps.ToWire(RsisEnumMaps.RegRootMap, root),
        ["subkey"] = subkey.ToJsonObject(),
        ["name"] = name.ToJsonObject(),
    });

    /// <summary>Deletes a registry key (<c>regDeleteKey</c>).</summary>
    public ScriptBuilder RegDeleteKey(RegRoot root, RsisExpr subkey, bool onlyIfEmpty = false) => Add(new JsonObject
    {
        ["type"] = "regDeleteKey",
        ["root"] = RsisEnumMaps.ToWire(RsisEnumMaps.RegRootMap, root),
        ["subkey"] = subkey.ToJsonObject(),
        ["onlyIfEmpty"] = onlyIfEmpty,
    });

    // ------------------------------------------------------------------
    // INI
    // ------------------------------------------------------------------

    /// <summary>Writes an INI key/value pair (<c>iniWrite</c>).</summary>
    public ScriptBuilder IniWrite(RsisPath file, RsisExpr section, RsisExpr key, RsisExpr value) => Add(new JsonObject
    {
        ["type"] = "iniWrite",
        ["file"] = file.ToJsonObject(),
        ["section"] = section.ToJsonObject(),
        ["key"] = key.ToJsonObject(),
        ["value"] = value.ToJsonObject(),
    });

    /// <summary>Deletes an INI key (<c>iniDeleteKey</c>).</summary>
    public ScriptBuilder IniDeleteKey(RsisPath file, RsisExpr section, RsisExpr key) => Add(new JsonObject
    {
        ["type"] = "iniDeleteKey",
        ["file"] = file.ToJsonObject(),
        ["section"] = section.ToJsonObject(),
        ["key"] = key.ToJsonObject(),
    });

    /// <summary>Deletes an INI section (<c>iniDeleteSection</c>).</summary>
    public ScriptBuilder IniDeleteSection(RsisPath file, RsisExpr section) => Add(new JsonObject
    {
        ["type"] = "iniDeleteSection",
        ["file"] = file.ToJsonObject(),
        ["section"] = section.ToJsonObject(),
    });

    /// <summary>Flushes cached INI writes (<c>iniFlush</c>).</summary>
    public ScriptBuilder IniFlush(RsisPath file) => Add(new JsonObject
    {
        ["type"] = "iniFlush",
        ["file"] = file.ToJsonObject(),
    });

    // ------------------------------------------------------------------
    // Shortcuts & Environment
    // ------------------------------------------------------------------

    /// <summary>Creates a Windows shell shortcut (<c>createShortcut</c>).</summary>
    public ScriptBuilder CreateShortcut(ShortcutSpec shortcut) => Add(new JsonObject
    {
        ["type"] = "createShortcut",
        ["shortcut"] = JsonSerializer.SerializeToNode(shortcut, RsisJson.WireOptions),
    });

    /// <summary>Creates a Windows shell shortcut from link and target paths.</summary>
    public ScriptBuilder CreateShortcut(
        string link,
        string target,
        string? parameters = null,
        string? description = null,
        string? iconFile = null,
        ushort iconIndex = 0,
        ShowWindowCmd? showCmd = null,
        bool removeOnUninstall = true) => CreateShortcut(new ShortcutSpec
    {
        Link = link,
        Target = target,
        Parameters = parameters,
        Description = description,
        IconFile = iconFile,
        IconIndex = iconIndex,
        ShowCmd = showCmd,
        RemoveOnUninstall = removeOnUninstall,
    });

    /// <summary>Sets an environment variable (<c>envSet</c>).</summary>
    public ScriptBuilder EnvSet(EnvScope scope, RsisExpr name, RsisExpr value) => Add(new JsonObject
    {
        ["type"] = "envSet",
        ["scope"] = RsisEnumMaps.ToWire(RsisEnumMaps.EnvScopeMap, scope),
        ["name"] = name.ToJsonObject(),
        ["value"] = value.ToJsonObject(),
    });

    /// <summary>Deletes an environment variable (<c>envDelete</c>).</summary>
    public ScriptBuilder EnvDelete(EnvScope scope, RsisExpr name) => Add(new JsonObject
    {
        ["type"] = "envDelete",
        ["scope"] = RsisEnumMaps.ToWire(RsisEnumMaps.EnvScopeMap, scope),
        ["name"] = name.ToJsonObject(),
    });

    /// <summary>Adds a directory to PATH (<c>envPathAdd</c>).</summary>
    public ScriptBuilder EnvPathAdd(EnvScope scope, RsisPath dir, bool prepend = false) => Add(new JsonObject
    {
        ["type"] = "envPathAdd",
        ["scope"] = RsisEnumMaps.ToWire(RsisEnumMaps.EnvScopeMap, scope),
        ["dir"] = dir.ToJsonObject(),
        ["prepend"] = prepend,
    });

    /// <summary>Removes a directory from PATH (<c>envPathRemove</c>).</summary>
    public ScriptBuilder EnvPathRemove(EnvScope scope, RsisPath dir) => Add(new JsonObject
    {
        ["type"] = "envPathRemove",
        ["scope"] = RsisEnumMaps.ToWire(RsisEnumMaps.EnvScopeMap, scope),
        ["dir"] = dir.ToJsonObject(),
    });

    // ------------------------------------------------------------------
    // Processes & COM
    // ------------------------------------------------------------------

    /// <summary>Executes a command line (<c>exec</c>).</summary>
    public ScriptBuilder Exec(RsisExpr command, bool wait = true, string? exitCodeVar = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "exec",
            ["command"] = command.ToJsonObject(),
            ["wait"] = wait,
        };
        if (exitCodeVar is not null) obj["exitCodeVar"] = exitCodeVar;
        return Add(obj);
    }

    /// <summary>Invokes ShellExecute (<c>shellExec</c>).</summary>
    public ScriptBuilder ShellExec(
        RsisExpr verb,
        RsisPath file,
        RsisExpr? parameters = null,
        ShowWindowCmd showCmd = ShowWindowCmd.ShowNormal,
        bool wait = false)
    {
        var obj = new JsonObject
        {
            ["type"] = "shellExec",
            ["verb"] = verb.ToJsonObject(),
            ["file"] = file.ToJsonObject(),
            ["showCmd"] = RsisEnumMaps.ToWire(RsisEnumMaps.ShowWindowCmdMap, showCmd),
            ["wait"] = wait,
        };
        if (parameters is not null) obj["params"] = parameters.ToJsonObject();
        return Add(obj);
    }

    /// <summary>Terminates a running process by image name (<c>processKill</c>).</summary>
    public ScriptBuilder ProcessKill(RsisExpr name) => Add(new JsonObject
    {
        ["type"] = "processKill",
        ["name"] = name.ToJsonObject(),
    });

    /// <summary>Registers or unregisters a COM DLL (<c>regDll</c>).</summary>
    public ScriptBuilder RegDll(RsisPath path, bool unregister = false) => Add(new JsonObject
    {
        ["type"] = "regDll",
        ["path"] = path.ToJsonObject(),
        ["unregister"] = unregister,
    });

    // ------------------------------------------------------------------
    // Logging & UI
    // ------------------------------------------------------------------

    /// <summary>Appends a line to the installation details log (<c>detailPrint</c>).</summary>
    public ScriptBuilder DetailPrint(RsisExpr text) => Add(new JsonObject
    {
        ["type"] = "detailPrint",
        ["text"] = text.ToJsonObject(),
    });

    /// <summary>Displays a Win32 MessageBox (<c>messageBox</c>).</summary>
    public ScriptBuilder MessageBox(
        RsisExpr text,
        uint flags = 0,
        int? silentDefault = null,
        string? resultVar = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "messageBox",
            ["flags"] = flags,
            ["text"] = text.ToJsonObject(),
        };
        if (silentDefault.HasValue) obj["silentDefault"] = silentDefault.Value;
        if (resultVar is not null) obj["resultVar"] = resultVar;
        return Add(obj);
    }

    /// <summary>Sets the value of a native custom UI control (<c>uiSetControl</c>).</summary>
    public ScriptBuilder UiSetControl(RsisExpr id, RsisExpr value) => Add(new JsonObject
    {
        ["type"] = "uiSetControl",
        ["id"] = id.ToJsonObject(),
        ["value"] = value.ToJsonObject(),
    });

    /// <summary>Enables or disables the wizard Next button (<c>uiSetNextEnabled</c>).</summary>
    public ScriptBuilder UiSetNextEnabled(RsisExpr enabled) => Add(new JsonObject
    {
        ["type"] = "uiSetNextEnabled",
        ["enabled"] = enabled.ToJsonObject(),
    });

    /// <summary>Updates the wizard header title and subtitle (<c>uiSetHeader</c>).</summary>
    public ScriptBuilder UiSetHeader(RsisExpr title, RsisExpr subtitle) => Add(new JsonObject
    {
        ["type"] = "uiSetHeader",
        ["title"] = title.ToJsonObject(),
        ["subtitle"] = subtitle.ToJsonObject(),
    });

    /// <summary>Sets branding footer text (<c>setBrandingText</c>).</summary>
    public ScriptBuilder SetBrandingText(RsisExpr text) => Add(new JsonObject
    {
        ["type"] = "setBrandingText",
        ["text"] = text.ToJsonObject(),
    });

    /// <summary>Sets the wizard window title (<c>setWindowTitle</c>).</summary>
    public ScriptBuilder SetWindowTitle(RsisExpr title) => Add(new JsonObject
    {
        ["type"] = "setWindowTitle",
        ["title"] = title.ToJsonObject(),
    });

    /// <summary>Raw <c>uiControlState</c> statement for actions <c>0..=15</c>.</summary>
    public ScriptBuilder UiControlState(RsisExpr target, byte action, IEnumerable<RsisExpr> args, string? resultVar = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "uiControlState",
            ["target"] = target.ToJsonObject(),
            ["action"] = action,
            ["args"] = ExprsToJson(args),
        };
        if (resultVar is not null) obj["resultVar"] = resultVar;
        return Add(obj);
    }

    /// <summary>Enables or disables a control (action 0).</summary>
    public ScriptBuilder SetControlEnabled(RsisExpr target, RsisExpr enabled) =>
        UiControlState(target, 0, [enabled]);

    /// <summary>Shows or hides a control (action 1).</summary>
    public ScriptBuilder SetControlVisible(RsisExpr target, RsisExpr visible) =>
        UiControlState(target, 1, [visible]);

    /// <summary>Reads a control's checked state into <paramref name="resultVar"/> (action 2).</summary>
    public ScriptBuilder GetControlState(RsisExpr target, string resultVar) =>
        UiControlState(target, 2, [], resultVar);

    /// <summary>Sets a control's checked state (action 3).</summary>
    public ScriptBuilder SetControlState(RsisExpr target, RsisExpr isChecked) =>
        UiControlState(target, 3, [isChecked]);

    /// <summary>Sets control foreground/background RGB colors (action 4; <c>-1</c> for default/transparent).</summary>
    public ScriptBuilder SetControlColors(RsisExpr target, RsisExpr fgRgb, RsisExpr bgRgb) =>
        UiControlState(target, 4, [fgRgb, bgRgb]);

    /// <summary>Sets control font (action 5).</summary>
    public ScriptBuilder SetControlFont(RsisExpr target, RsisExpr faceName, RsisExpr sizePt, RsisExpr? weight = null) =>
        UiControlState(target, 5, [faceName, sizePt, weight ?? RsisExpr.Int(400)]);

    /// <summary>Adds an item to a comboBox or listBox (action 6).</summary>
    public ScriptBuilder AddControlItem(RsisExpr target, RsisExpr text) =>
        UiControlState(target, 6, [text]);

    /// <summary>Reads the selected index/value into <paramref name="resultVar"/> (action 7).</summary>
    public ScriptBuilder GetControlSelection(RsisExpr target, string resultVar) =>
        UiControlState(target, 7, [], resultVar);

    /// <summary>Sets control image resource or path (action 8).</summary>
    public ScriptBuilder SetControlImage(RsisExpr target, RsisExpr resourceOrPath) =>
        UiControlState(target, 8, [resourceOrPath]);

    /// <summary>Reads control text into <paramref name="resultVar"/> (action 9).</summary>
    public ScriptBuilder GetControlText(RsisExpr target, string resultVar) =>
        UiControlState(target, 9, [], resultVar);

    /// <summary>Sets control text (action 10).</summary>
    public ScriptBuilder SetControlText(RsisExpr target, RsisExpr text) =>
        UiControlState(target, 10, [text]);

    /// <summary>Moves and resizes a control (action 11).</summary>
    public ScriptBuilder SetControlBounds(RsisExpr target, RsisExpr x, RsisExpr y, RsisExpr width, RsisExpr height, bool rawPx = false) =>
        UiControlState(target, 11, [x, y, width, height, RsisExpr.Bool(rawPx)]);

    /// <summary>Sets input placeholder text (action 12).</summary>
    public ScriptBuilder SetControlPlaceholder(RsisExpr target, RsisExpr text) =>
        UiControlState(target, 12, [text]);

    /// <summary>Sets progress bar value and optional maximum (action 13).</summary>
    public ScriptBuilder SetControlProgress(RsisExpr target, RsisExpr value, RsisExpr? max = null) =>
        UiControlState(target, 13, max is null ? [value] : [value, max]);

    /// <summary>Toggles indeterminate marquee mode on a progress bar (action 14).</summary>
    public ScriptBuilder SetControlMarquee(RsisExpr target, RsisExpr enabled, RsisExpr? speedMs = null) =>
        UiControlState(target, 14, [enabled, speedMs ?? RsisExpr.Int(30)]);

    /// <summary>Sets control tooltip text (action 15).</summary>
    public ScriptBuilder SetControlTooltip(RsisExpr target, RsisExpr text) =>
        UiControlState(target, 15, [text]);

    /// <summary>Controls a wizard button (<c>uiWizardButton</c>).</summary>
    public ScriptBuilder WizardButton(WizardButton which, byte action, RsisExpr value) => Add(new JsonObject
    {
        ["type"] = "uiWizardButton",
        ["which"] = (byte)which,
        ["action"] = action,
        ["value"] = value.ToJsonObject(),
    });

    /// <summary>Enables or disables a wizard button (action 0).</summary>
    public ScriptBuilder SetWizardButtonEnabled(WizardButton which, RsisExpr enabled) =>
        WizardButton(which, 0, enabled);

    /// <summary>Shows or hides a wizard button (action 1).</summary>
    public ScriptBuilder SetWizardButtonVisible(WizardButton which, RsisExpr visible) =>
        WizardButton(which, 1, visible);

    /// <summary>Sets a wizard button label (action 2).</summary>
    public ScriptBuilder SetWizardButtonText(WizardButton which, RsisExpr text) =>
        WizardButton(which, 2, text);

    /// <summary>Emits Direct2D drawing operations on a canvas control (<c>uiCanvas</c>).</summary>
    public ScriptBuilder Canvas(RsisExpr target, Action<CanvasBuilder> draw)
    {
        var builder = new CanvasBuilder(target, stmt => Add(stmt.ToJsonObject()));
        draw(builder);
        return this;
    }

    /// <summary>Updates window theme at runtime (<c>uiSetTheme</c>; <c>-2</c> keeps accent unchanged, <c>-1</c> resets to system accent).</summary>
    public ScriptBuilder SetTheme(
        UiColorScheme? colorScheme = null,
        UiBackdrop? backdrop = null,
        UiCornerPreference? corner = null,
        long accentColor = -2) =>
        SetTheme(
            colorScheme.HasValue ? RsisExpr.Str(RsisEnumMaps.ToWire(RsisEnumMaps.UiColorSchemeMap, colorScheme.Value)) : RsisExpr.Str(""),
            backdrop.HasValue ? RsisExpr.Str(RsisEnumMaps.ToWire(RsisEnumMaps.UiBackdropMap, backdrop.Value)) : RsisExpr.Str(""),
            corner.HasValue ? RsisExpr.Str(RsisEnumMaps.ToWire(RsisEnumMaps.UiCornerMap, corner.Value)) : RsisExpr.Str(""),
            RsisExpr.Int(accentColor));

    /// <summary>Updates window theme at runtime using dynamic expressions (<c>uiSetTheme</c>).</summary>
    public ScriptBuilder SetTheme(
        RsisExpr colorScheme,
        RsisExpr backdrop,
        RsisExpr corner,
        RsisExpr accentColor) => Add(new JsonObject
    {
        ["type"] = "uiSetTheme",
        ["colorScheme"] = colorScheme.ToJsonObject(),
        ["backdrop"] = backdrop.ToJsonObject(),
        ["corner"] = corner.ToJsonObject(),
        ["accentColor"] = accentColor.ToJsonObject(),
    });

    /// <summary>Sends a Win32 message to a UI control (<c>uiSendMessage</c>).</summary>
    public ScriptBuilder UiSendMessage(
        RsisExpr target,
        RsisExpr msg,
        RsisExpr wParam,
        RsisExpr lParam,
        string? resultVar = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "uiSendMessage",
            ["target"] = target.ToJsonObject(),
            ["msg"] = msg.ToJsonObject(),
            ["wParam"] = wParam.ToJsonObject(),
            ["lParam"] = lParam.ToJsonObject(),
        };
        if (resultVar is not null) obj["resultVar"] = resultVar;
        return Add(obj);
    }

    /// <summary>Runs named functions asynchronously on a background thread (<c>uiRunAsync</c>).</summary>
    public ScriptBuilder RunBackground(string taskFunc, string? onDoneFunc = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "uiRunAsync",
            ["taskFunc"] = taskFunc,
        };
        if (onDoneFunc is not null) obj["onDoneFunc"] = onDoneFunc;
        return Add(obj);
    }

    /// <summary>Runs inline delegates asynchronously, auto-synthesizing unique <c>SpecFunction</c>s (<c>uiRunAsync</c>).</summary>
    public ScriptBuilder RunBackground(Action<ScriptBuilder> task, Action<ScriptBuilder>? onDone = null)
    {
        string taskName = _registry.RegisterGenerated("bg_task", task);
        string? doneName = onDone is not null ? _registry.RegisterGenerated("bg_done", onDone) : null;
        return RunBackground(taskName, doneName);
    }

    // ------------------------------------------------------------------
    // Plugins: nsDialogs, StartMenu, LangDialog, UserInfo
    // ------------------------------------------------------------------

    /// <summary>Invokes an <c>nsDialogs</c> plugin operation (<c>nsDialog</c>).</summary>
    public ScriptBuilder NsDialog(NsDialogOp op, IEnumerable<RsisExpr>? args = null, string? resultVar = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "nsDialog",
            ["dialogOp"] = RsisEnumMaps.ToWire(RsisEnumMaps.NsDialogOpMap, op),
            ["args"] = ExprsToJson(args ?? []),
        };
        if (resultVar is not null) obj["resultVar"] = resultVar;
        return Add(obj);
    }

    /// <summary>Invokes a <c>StartMenu</c> plugin operation (<c>startMenu</c>).</summary>
    public ScriptBuilder StartMenu(StartMenuOp op, IEnumerable<RsisExpr>? args = null, string? resultVar = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "startMenu",
            ["menuOp"] = RsisEnumMaps.ToWire(RsisEnumMaps.StartMenuOpMap, op),
            ["args"] = ExprsToJson(args ?? []),
        };
        if (resultVar is not null) obj["resultVar"] = resultVar;
        return Add(obj);
    }

    /// <summary>Invokes the language selection dialog (<c>langDialog</c>).</summary>
    public ScriptBuilder LangDialog(IEnumerable<RsisExpr>? args = null, string? resultVar = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "langDialog",
            ["args"] = ExprsToJson(args ?? []),
        };
        if (resultVar is not null) obj["resultVar"] = resultVar;
        return Add(obj);
    }

    /// <summary>Invokes a <c>UserInfo</c> plugin operation (<c>userInfo</c>).</summary>
    public ScriptBuilder UserInfo(UserInfoOp op, string? resultVar = null)
    {
        var obj = new JsonObject
        {
            ["type"] = "userInfo",
            ["infoOp"] = RsisEnumMaps.ToWire(RsisEnumMaps.UserInfoOpMap, op),
        };
        if (resultVar is not null) obj["resultVar"] = resultVar;
        return Add(obj);
    }
}
