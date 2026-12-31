package rsis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// RunOptions controls CLI discovery and SdkRequest.options fields.
type RunOptions struct {
	RsisPath         string
	Out              string
	BaseDir          string
	StubDir          string
	Stub             string
	Arch             TargetArch
	Compressor       CompressionCodec
	Solid            *bool
	Level            *uint32
	DictSize         *uint32
	Reproducible     bool
	WarningsAsErrors bool
}

// ValidationDiagnostic describes a single semantic validation issue reported by RSIS.
type ValidationDiagnostic struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// SDKError is returned when rsis sdk execution or compilation fails.
type SDKError struct {
	Command     string
	ExitCode    int
	Message     string
	Diagnostics []ValidationDiagnostic
	Stderr      string
}

func (e *SDKError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "rsis sdk %s failed", e.Command)
	if e.ExitCode != 0 {
		fmt.Fprintf(&b, " (exit %d)", e.ExitCode)
	}
	if e.Message != "" {
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	if len(e.Diagnostics) > 0 {
		b.WriteString(" [")
		for i, d := range e.Diagnostics {
			if i > 0 {
				b.WriteString("; ")
			}
			if d.Path != "" {
				fmt.Fprintf(&b, "%s: %s", d.Path, d.Message)
			} else {
				b.WriteString(d.Message)
			}
		}
		b.WriteString("]")
	}
	if e.Message == "" && e.Stderr != "" {
		fmt.Fprintf(&b, ": %s", strings.TrimSpace(e.Stderr))
	}
	return b.String()
}

// BuildSectionStats reports compiled manifest metrics for install or uninstall.
type BuildSectionStats struct {
	PageCount                 int   `json:"page_count"`
	SectionCount              int   `json:"section_count"`
	FunctionCount             int   `json:"function_count"`
	InstructionCount          int   `json:"instruction_count"`
	LangCount                 int   `json:"lang_count"`
	ConstCount                int   `json:"const_count"`
	CodeTargetCount           int   `json:"code_target_count"`
	CtlColorsCount            int   `json:"ctl_colors_count"`
	ManifestUncompressedBytes int64 `json:"manifest_uncompressed_bytes"`
}

// BuildReport is the structured stdout JSON returned by `rsis sdk build`.
type BuildReport struct {
	Ok                    bool               `json:"ok"`
	Protocol              string             `json:"protocol,omitempty"`
	Frontend              string             `json:"frontend"`
	OutPath               string             `json:"out_path"`
	Target                string             `json:"target"`
	Codec                 string             `json:"codec"`
	Solid                 bool               `json:"solid"`
	StubSource            string             `json:"stub_source"`
	TotalSize             int64              `json:"total_size"`
	OverlayOffset         int64              `json:"overlay_offset"`
	OverlaySize           int64              `json:"overlay_size"`
	PayloadSize           int64              `json:"payload_size"`
	UncompressedTotalSize int64              `json:"uncompressed_total_size"`
	HeaderSHA256          string             `json:"header_sha256"`
	BodySHA256            string             `json:"body_sha256"`
	UniqueAssets          int                `json:"unique_assets"`
	DeduplicatedAssets    int                `json:"deduplicated_assets"`
	Install               BuildSectionStats  `json:"install"`
	Uninstall             *BuildSectionStats `json:"uninstall,omitempty"`
	Warnings              []string           `json:"warnings"`
	Echoes                []string           `json:"echoes"`
}

// ValidationReport is the structured stdout JSON returned by `rsis sdk validate`.
type ValidationReport struct {
	Ok          bool                   `json:"ok"`
	Protocol    string                 `json:"protocol"`
	Diagnostics []ValidationDiagnostic `json:"diagnostics"`
	Error       string                 `json:"error,omitempty"`
}

// DoctorReport is the structured stdout JSON returned by `rsis sdk doctor`.
type DoctorReport struct {
	Ok                 bool            `json:"ok"`
	Version            string          `json:"version"`
	Protocol           string          `json:"protocol"`
	SupportedProtocols []string        `json:"supportedProtocols,omitempty"`
	Capabilities       map[string]bool `json:"capabilities,omitempty"`
	Executable         string          `json:"executable"`
	StubsDir           string          `json:"stubsDir"`
	AvailableStubs     []string        `json:"availableStubs"`
}

// DumpIRReport is the structured stdout JSON returned by `rsis sdk dump-ir`.
type DumpIRReport struct {
	Frontend            string          `json:"frontend"`
	Protocol            string          `json:"protocol"`
	Target              string          `json:"target"`
	Codec               string          `json:"codec"`
	Solid               bool            `json:"solid"`
	OutFile             string          `json:"out_file"`
	InstallAssetCount   int             `json:"install_asset_count"`
	UninstallAssetCount int             `json:"uninstall_asset_count"`
	InstallManifest     json.RawMessage `json:"install_manifest"`
	UninstallManifest   json.RawMessage `json:"uninstall_manifest,omitempty"`
}

// ResolveRsisExecutable resolves the rsis binary in exact PROTOCOL.md priority order:
//  1. explicitPath (RunOptions.RsisPath)
//  2. RSIS_BIN environment variable
//  3. RSIS_EXECUTABLE environment variable
//  4. "rsis" (or "rsis.exe" on Windows) on PATH
func ResolveRsisExecutable(explicitPath string) (string, error) {
	if v := strings.TrimSpace(explicitPath); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(os.Getenv("RSIS_BIN")); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(os.Getenv("RSIS_EXECUTABLE")); v != "" {
		return v, nil
	}
	if p, err := exec.LookPath("rsis"); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath("rsis.exe"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("rsis: executable not found (set RunOptions.RsisPath, RSIS_BIN, RSIS_EXECUTABLE, or add rsis to PATH)")
}

// mergeRunOptions merges zero or more RunOptions left-to-right so later non-zero
// fields cleanly override earlier ones rather than silently dropping opts[1:].
func mergeRunOptions(opts []RunOptions) RunOptions {
	var merged RunOptions
	for _, o := range opts {
		if o.RsisPath != "" {
			merged.RsisPath = o.RsisPath
		}
		if o.Out != "" {
			merged.Out = o.Out
		}
		if o.BaseDir != "" {
			merged.BaseDir = o.BaseDir
		}
		if o.StubDir != "" {
			merged.StubDir = o.StubDir
		}
		if o.Stub != "" {
			merged.Stub = o.Stub
		}
		if o.Arch != "" {
			merged.Arch = o.Arch
		}
		if o.Compressor != "" {
			merged.Compressor = o.Compressor
		}
		if o.Solid != nil {
			merged.Solid = o.Solid
		}
		if o.Level != nil {
			merged.Level = o.Level
		}
		if o.DictSize != nil {
			merged.DictSize = o.DictSize
		}
		if o.Reproducible {
			merged.Reproducible = true
		}
		if o.WarningsAsErrors {
			merged.WarningsAsErrors = true
		}
	}
	return merged
}

func buildRequest(spec InstallerSpec, opt RunOptions) SDKRequest {
	var buildOpts *SDKBuildOptions
	if opt.Out != "" || opt.BaseDir != "" || opt.StubDir != "" || opt.Stub != "" ||
		opt.Arch != "" || opt.Compressor != "" || opt.Solid != nil || opt.Level != nil ||
		opt.DictSize != nil || opt.Reproducible || opt.WarningsAsErrors {
		buildOpts = &SDKBuildOptions{
			Out:              opt.Out,
			BaseDir:          opt.BaseDir,
			StubDir:          opt.StubDir,
			Stub:             opt.Stub,
			Arch:             opt.Arch,
			Compressor:       opt.Compressor,
			Solid:            opt.Solid,
			Level:            opt.Level,
			DictSize:         opt.DictSize,
			Reproducible:     opt.Reproducible,
			WarningsAsErrors: opt.WarningsAsErrors,
		}
	}
	return SDKRequest{
		Protocol: ProtocolVersion,
		SDK: &SDKMetadata{
			Language: "go",
			Version:  SDKVersion,
		},
		Options: buildOpts,
		Spec:    spec,
	}
}

// ToSDKRequestJSON encodes an InstallerSpec inside the versioned rsis-sdk/v1 wire envelope.
func ToSDKRequestJSON(spec InstallerSpec, opts ...RunOptions) ([]byte, error) {
	req := buildRequest(spec, mergeRunOptions(opts))
	return json.MarshalIndent(req, "", "  ")
}

func invokeRSIS(ctx context.Context, subcommand string, args []string, stdin []byte, opt RunOptions) (stdout, stderr []byte, exitCode int, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	exe, resolveErr := ResolveRsisExecutable(opt.RsisPath)
	if resolveErr != nil {
		return nil, nil, 0, resolveErr
	}
	fullArgs := append([]string{"sdk", subcommand}, args...)
	cmd := exec.CommandContext(ctx, exe, fullArgs...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	stdout = outBuf.Bytes()
	stderr = errBuf.Bytes()
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
			return stdout, stderr, exitCode, runErr
		}
		return stdout, stderr, 0, fmt.Errorf("rsis sdk %s (%s): %w", subcommand, filepath.Clean(exe), runErr)
	}
	return stdout, stderr, 0, nil
}

type sdkFailurePayload struct {
	Ok          bool                   `json:"ok"`
	Error       string                 `json:"error"`
	Diagnostics []ValidationDiagnostic `json:"diagnostics"`
}

func stripBOM(data []byte) []byte {
	return bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
}

func parseFailureError(subcommand string, exitCode int, stdout, stderr []byte, fallback error) *SDKError {
	sdkErr := &SDKError{
		Command:  subcommand,
		ExitCode: exitCode,
		Stderr:   string(stderr),
	}
	cleaned := stripBOM(stdout)
	if len(bytes.TrimSpace(cleaned)) > 0 {
		var fail sdkFailurePayload
		if json.Unmarshal(cleaned, &fail) == nil {
			sdkErr.Message = fail.Error
			sdkErr.Diagnostics = fail.Diagnostics
		}
	}
	if sdkErr.Message == "" && fallback != nil && sdkErr.Stderr == "" {
		sdkErr.Message = fallback.Error()
	}
	return sdkErr
}

// Build compiles an InstallerSpec via `rsis sdk build`, piping rsis-sdk/v1 JSON over stdin.
func Build(ctx context.Context, spec InstallerSpec, opts ...RunOptions) (*BuildReport, error) {
	opt := mergeRunOptions(opts)
	payload, err := ToSDKRequestJSON(spec, opt)
	if err != nil {
		return nil, err
	}
	args := []string{"--stdin"}
	if opt.Out != "" {
		args = append(args, "-o", opt.Out)
	}
	if opt.BaseDir != "" {
		args = append(args, "--base-dir", opt.BaseDir)
	}
	if opt.StubDir != "" {
		args = append(args, "--stub-dir", opt.StubDir)
	}
	if opt.Stub != "" {
		args = append(args, "--stub", opt.Stub)
	}
	if opt.Arch != "" {
		args = append(args, "--arch", string(opt.Arch))
	}
	if opt.Reproducible {
		args = append(args, "--reproducible")
	}
	if opt.WarningsAsErrors {
		args = append(args, "--warnings-as-errors")
	}
	stdout, stderr, exitCode, runErr := invokeRSIS(ctx, "build", args, payload, opt)
	if runErr != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, parseFailureError("build", exitCode, stdout, stderr, runErr)
	}
	var report BuildReport
	if err := json.Unmarshal(stripBOM(stdout), &report); err != nil {
		return nil, &SDKError{
			Command:  "build",
			Message:  fmt.Sprintf("failed to decode build report JSON: %v", err),
			Stderr:   string(stderr),
		}
	}
	if !report.Ok {
		return nil, parseFailureError("build", exitCode, stdout, stderr, nil)
	}
	return &report, nil
}

// Validate checks an InstallerSpec via `rsis sdk validate`.
// When semantic validation fails (exit code 1 with valid JSON report), it returns
// the populated *ValidationReport (with Ok == false and Diagnostics) and a nil error.
func Validate(ctx context.Context, spec InstallerSpec, opts ...RunOptions) (*ValidationReport, error) {
	opt := mergeRunOptions(opts)
	payload, err := ToSDKRequestJSON(spec, opt)
	if err != nil {
		return nil, err
	}
	args := []string{"--stdin"}
	if opt.BaseDir != "" {
		args = append(args, "--base-dir", opt.BaseDir)
	}
	stdout, stderr, exitCode, runErr := invokeRSIS(ctx, "validate", args, payload, opt)
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	cleaned := stripBOM(stdout)
	if (exitCode == 0 || exitCode == 1) && len(bytes.TrimSpace(cleaned)) > 0 {
		var report ValidationReport
		if err := json.Unmarshal(cleaned, &report); err == nil {
			return &report, nil
		}
	}
	if runErr != nil {
		return nil, parseFailureError("validate", exitCode, stdout, stderr, runErr)
	}
	return nil, &SDKError{
		Command: "validate",
		Message: "rsis sdk validate returned empty or invalid JSON output",
		Stderr:  string(stderr),
	}
}

// DumpIR returns the compiled VM IR report via `rsis sdk dump-ir`.
func DumpIR(ctx context.Context, spec InstallerSpec, opts ...RunOptions) (*DumpIRReport, error) {
	opt := mergeRunOptions(opts)
	payload, err := ToSDKRequestJSON(spec, opt)
	if err != nil {
		return nil, err
	}
	args := []string{"--stdin"}
	if opt.BaseDir != "" {
		args = append(args, "--base-dir", opt.BaseDir)
	}
	stdout, stderr, exitCode, runErr := invokeRSIS(ctx, "dump-ir", args, payload, opt)
	if runErr != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, parseFailureError("dump-ir", exitCode, stdout, stderr, runErr)
	}
	var report DumpIRReport
	if err := json.Unmarshal(stripBOM(stdout), &report); err != nil {
		return nil, &SDKError{
			Command: "dump-ir",
			Message: fmt.Sprintf("failed to decode dump-ir JSON: %v", err),
			Stderr:  string(stderr),
		}
	}
	return &report, nil
}

// DumpIRDisasm returns the human-readable VmModule disassembly via `rsis sdk dump-ir --disasm`.
func DumpIRDisasm(ctx context.Context, spec InstallerSpec, opts ...RunOptions) (string, error) {
	opt := mergeRunOptions(opts)
	payload, err := ToSDKRequestJSON(spec, opt)
	if err != nil {
		return "", err
	}
	args := []string{"--stdin", "--disasm"}
	if opt.BaseDir != "" {
		args = append(args, "--base-dir", opt.BaseDir)
	}
	stdout, stderr, exitCode, runErr := invokeRSIS(ctx, "dump-ir", args, payload, opt)
	if runErr != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", parseFailureError("dump-ir", exitCode, stdout, stderr, runErr)
	}
	return string(stdout), nil
}

// Doctor queries the rsis executable and stub environment via `rsis sdk doctor`.
func Doctor(ctx context.Context, opts ...RunOptions) (*DoctorReport, error) {
	opt := mergeRunOptions(opts)
	var args []string
	if opt.StubDir != "" {
		args = append(args, "--stub-dir", opt.StubDir)
	}
	stdout, stderr, exitCode, runErr := invokeRSIS(ctx, "doctor", args, nil, opt)
	if runErr != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, parseFailureError("doctor", exitCode, stdout, stderr, runErr)
	}
	var report DoctorReport
	if err := json.Unmarshal(stripBOM(stdout), &report); err != nil {
		return nil, &SDKError{
			Command: "doctor",
			Message: fmt.Sprintf("failed to decode doctor JSON: %v", err),
			Stderr:  string(stderr),
		}
	}
	return &report, nil
}

// Schema returns the combined Draft 2020-12 JSON Schema emitted by `rsis sdk schema`.
func Schema(ctx context.Context, opts ...RunOptions) (string, error) {
	opt := mergeRunOptions(opts)
	stdout, stderr, exitCode, runErr := invokeRSIS(ctx, "schema", nil, nil, opt)
	if runErr != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", parseFailureError("schema", exitCode, stdout, stderr, runErr)
	}
	return string(stripBOM(stdout)), nil
}
