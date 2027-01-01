// Package contract gives the parts that the machine-readable commands of pmg
// share: the -o flag, the JSON writer, the exit code and the report of the
// SafeDep tool contract.
package contract

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/pmg/internal/platform"
	"github.com/safedep/pmg/internal/version"
	"github.com/spf13/cobra"
)

// Tool is the name of pmg in each document of the contract.
const Tool = "pmg"

// The kinds of a setup entry that pmg adds to the kinds of the contract.
const (
	// WroteShellBlock is a block of lines that pmg adds to a shell startup
	// file of the user. pmg owns the block and not the file.
	WroteShellBlock toolcontract.WroteKind = "shell_block"
	// WrotePathEntry is a folder that pmg adds to a PATH list that the OS
	// keeps, such as the PATH of the user or of the machine on Windows.
	WrotePathEntry toolcontract.WroteKind = "path_entry"
)

// Format is the value of the -o flag.
type Format string

const (
	FormatText Format = "text"
	FormatJSON Format = "json"
)

func (f *Format) String() string { return string(*f) }

func (f *Format) Set(value string) error {
	switch Format(value) {
	case FormatText, FormatJSON:
		*f = Format(value)
		return nil
	}
	return fmt.Errorf("unknown output format %q: use text or json", value)
}

func (f *Format) Type() string { return "format" }

// JSON reports whether the command prints one JSON document.
func (f *Format) JSON() bool { return *f == FormatJSON }

// JSONRequested reports whether cmd prints one JSON document. The root reads
// it before the command runs, so nothing else reaches stdout.
func JSONRequested(cmd *cobra.Command) bool {
	f := cmd.Flags().Lookup("output")
	if f == nil {
		return false
	}
	format, ok := f.Value.(*Format)
	return ok && format.JSON()
}

// AddOutputFlag adds -o, --output to cmd.
func AddOutputFlag(cmd *cobra.Command) *Format {
	f := FormatText
	cmd.Flags().VarP(&f, "output", "o", "Output format: text or json")
	return &f
}

// Version is the version document of pmg.
func Version() toolcontract.Version {
	return toolcontract.Version{
		Tool:     Tool,
		Version:  cmp.Or(version.Version, "unknown"),
		Commit:   version.Commit,
		OS:       platform.OSName(),
		Arch:     runtime.GOARCH,
		Contract: fmt.Sprintf("%s/%d", toolcontract.ContractName, toolcontract.CurrentMajor),
		UseCases: []string{toolcontract.UseCasePackages},
	}
}

// NewReport returns an empty report of pmg.
func NewReport() toolcontract.Report {
	return toolcontract.Report{Schema: toolcontract.ReportSchema, Tool: Tool, Issues: []toolcontract.Issue{}}
}

// Write prints v as one JSON document.
func Write(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("write the JSON output: %w", err)
	}
	return nil
}

// WithMessagesOnStderr runs fn with os.Stdout set to os.Stderr. The messages
// that fn prints go to stderr, so stdout holds only the JSON document of the
// command.
func WithMessagesOnStderr(fn func()) {
	out := os.Stdout
	os.Stdout = os.Stderr
	defer func() { os.Stdout = out }()
	fn()
}

// ExitError ends the command with an exit code and prints nothing. The
// document on stdout already tells the reader the result.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string { return "" }
func (e *ExitError) ExitCode() int { return e.Code }

// Exit returns the error that ends cmd with code, or nil for code 0.
func Exit(cmd *cobra.Command, code int) error {
	if code == toolcontract.ExitOK {
		return nil
	}
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	return &ExitError{Code: code}
}
