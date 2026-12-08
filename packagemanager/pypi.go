package packagemanager

import (
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/pflag"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
)

type pypiCommandParser interface {
	ParseCommand(args []string) (*ParsedCommand, error)
}

type PypiPackageManagerConfig struct {
	InstallCommands     []string
	NonDownloadCommands []string
	InstallBoolFlags    []BoolFlag
	CommandName         string
}

// The boolean flag lists below were checked against the help output of the
// install commands of pip 26.3, uv 0.13 and poetry 2.5.
var pipInstallBoolFlags = []BoolFlag{
	{Name: "upgrade", Shorthand: "U"},
	{Name: "ignore-installed", Shorthand: "I"},
	{Name: "force-reinstall"},
	{Name: "user"},
	{Name: "no-deps"},
	{Name: "only-deps"},
	{Name: "dry-run"},
	{Name: "ignore-requires-python"},
	{Name: "no-build-isolation"},
	{Name: "check-build-dependencies"},
	{Name: "break-system-packages"},
	{Name: "compile"},
	{Name: "no-compile"},
	{Name: "no-warn-script-location"},
	{Name: "no-warn-conflicts"},
	{Name: "require-hashes"},
	{Name: "no-require-hashes"},
	{Name: "no-clean"},
	{Name: "pre"},
	{Name: "prefer-binary"},
	{Name: "no-index"},
	{Name: "debug"},
	{Name: "isolated"},
	{Name: "require-virtualenv"},
	{Name: "verbose", Shorthand: "v"},
	{Name: "quiet", Shorthand: "q"},
	{Name: "no-input"},
	{Name: "no-proxy-env"},
	{Name: "no-cache-dir"},
	{Name: "disable-pip-version-check"},
	{Name: "no-color"},
}

// uv add, uv pip install and uv tool install share a parser. A flag that takes
// a value in any of them, such as --editable or --no-binary, is not listed.
var uvInstallBoolFlags = []BoolFlag{
	{Name: "upgrade", Shorthand: "U"},
	{Name: "dev"},
	{Name: "raw"},
	{Name: "lfs"},
	{Name: "no-sync"},
	{Name: "locked"},
	{Name: "frozen"},
	{Name: "active"},
	{Name: "workspace"},
	{Name: "no-workspace"},
	{Name: "no-install-project"},
	{Name: "no-install-workspace"},
	{Name: "no-install-local"},
	{Name: "no-index"},
	{Name: "no-sources"},
	{Name: "reinstall"},
	{Name: "compile-bytecode"},
	{Name: "no-build-isolation"},
	{Name: "no-build"},
	{Name: "require-build-hashes"},
	{Name: "no-require-build-hashes"},
	{Name: "no-cache", Shorthand: "n"},
	{Name: "refresh"},
	{Name: "managed-python"},
	{Name: "no-managed-python"},
	{Name: "no-python-downloads"},
	{Name: "quiet", Shorthand: "q"},
	{Name: "verbose", Shorthand: "v"},
	{Name: "system-certs"},
	{Name: "offline"},
	{Name: "no-progress"},
	{Name: "no-config"},
	{Name: "no-editable"},
	{Name: "all-extras"},
	{Name: "no-deps"},
	{Name: "require-hashes"},
	{Name: "no-verify-hashes"},
	{Name: "system"},
	{Name: "break-system-packages"},
	{Name: "no-break-system-packages"},
	{Name: "exact"},
	{Name: "strict"},
	{Name: "dry-run"},
	{Name: "check"},
	{Name: "user"},
	{Name: "force"},
}

var poetryAddBoolFlags = []BoolFlag{
	{Name: "dev", Shorthand: "D"},
	{Name: "editable", Shorthand: "e"},
	{Name: "allow-prereleases"},
	{Name: "dry-run"},
	{Name: "lock"},
	{Name: "quiet", Shorthand: "q"},
	{Name: "verbose", Shorthand: "v"},
	{Name: "ansi"},
	{Name: "no-ansi"},
	{Name: "no-interaction", Shorthand: "n"},
	{Name: "no-plugins"},
	{Name: "no-cache"},
}

func DefaultPipPackageManagerConfig() PypiPackageManagerConfig {
	return PypiPackageManagerConfig{
		InstallCommands: []string{"install"},
		NonDownloadCommands: []string{
			// Removal — no registry download
			"uninstall",
			// Inspection / read-only
			"list", "show", "check", "freeze", "config",
		},
		InstallBoolFlags: pipInstallBoolFlags,
		CommandName:      "pip",
	}
}

func DefaultPip3PackageManagerConfig() PypiPackageManagerConfig {
	return PypiPackageManagerConfig{
		InstallCommands: []string{"install"},
		NonDownloadCommands: []string{
			"uninstall",
			"list", "show", "check", "freeze", "config",
		},
		InstallBoolFlags: pipInstallBoolFlags,
		CommandName:      "pip3",
	}
}

func DefaultUvPackageManagerConfig() PypiPackageManagerConfig {
	return PypiPackageManagerConfig{
		InstallCommands: []string{"add", "install"},
		// uv uses nested subcommands (e.g., `uv pip list`, `uv tool run`) making it
		// unsafe to classify commands by a single arg scan. Run the proxy for all
		// non-install uv commands to avoid missing coverage.
		NonDownloadCommands: []string{},
		InstallBoolFlags:    uvInstallBoolFlags,
		CommandName:         "uv",
	}
}

func DefaultPoetryPackageManagerConfig() PypiPackageManagerConfig {
	return PypiPackageManagerConfig{
		InstallCommands: []string{"add"},
		NonDownloadCommands: []string{
			// Removal
			"remove",
			// Inspection / read-only
			"show", "config", "check",
		},
		InstallBoolFlags: poetryAddBoolFlags,
		CommandName:      "poetry",
	}
}

type pypiPackageManager struct {
	Config PypiPackageManagerConfig
	parser pypiCommandParser
}

func NewPypiPackageManager(config PypiPackageManagerConfig) (*pypiPackageManager, error) {
	var parser pypiCommandParser

	switch config.CommandName {
	case "pip":
		parser = NewPipCommandParser(config)
	case "uv":
		parser = NewUVCommandParser(config)
	case "poetry":
		parser = NewPoetryCommandParser(config)
	case "pip3":
		parser = NewPipCommandParser(config)
	default:
		return nil, fmt.Errorf("unsupported package manager: %s", config.CommandName)
	}

	return &pypiPackageManager{
		Config: config,
		parser: parser,
	}, nil
}

var _ PackageManager = &pypiPackageManager{}

func (pypi *pypiPackageManager) Name() string {
	return pypi.Config.CommandName
}

func (pypi *pypiPackageManager) Ecosystem() packagev1.Ecosystem {
	return packagev1.Ecosystem_ECOSYSTEM_PYPI
}

func (pypi *pypiPackageManager) ParseCommand(args []string) (*ParsedCommand, error) {
	return pypi.parser.ParseCommand(args)
}

type pipCommandParser struct {
	config PypiPackageManagerConfig
}

func NewPipCommandParser(config PypiPackageManagerConfig) pypiCommandParser {
	return &pipCommandParser{
		config: config,
	}
}

func (p *pipCommandParser) ParseCommand(args []string) (*ParsedCommand, error) {
	// Remove 'pip' if it's the first argument
	if len(args) > 0 && (args[0] == "pip" || args[0] == "pip3") {
		args = args[1:]
	}

	command := Command{Exe: p.config.CommandName, Args: args}

	if len(args) < 1 {
		return &ParsedCommand{Command: command}, nil
	}

	// Find the install command
	var installCmdIndex = -1
	for idx, arg := range args {
		if slices.Contains(p.config.InstallCommands, arg) {
			installCmdIndex = idx
			break
		}
	}

	if installCmdIndex == -1 {
		return &ParsedCommand{Command: command, IsKnownNonDownloadCommand: IsFirstNonFlagArgInList(args, p.config.NonDownloadCommands)}, nil
	}

	// Extract arguments after the install command
	installArgs := args[installCmdIndex+1:]

	flagSet := pflag.NewFlagSet(p.config.CommandName, pflag.ContinueOnError)
	flagSet.SetOutput(io.Discard)
	flagSet.ParseErrorsAllowlist.UnknownFlags = true

	// Define flags
	var requirementFiles []string
	registerBoolFlags(flagSet, p.config.InstallBoolFlags)
	flagSet.StringArrayVarP(&requirementFiles, "requirement", "r", nil, "Install from requirement file")

	// Parse arguments (supports interleaved flags + positional args)
	err := flagSet.Parse(installArgs)
	if err != nil {
		return &ParsedCommand{
			Command: command,
		}, nil
	}

	// Get remaining arguments (package names)
	packages := flagSet.Args()

	// Determine if this is a manifest install
	isManifestInstall := len(requirementFiles) > 0

	// Process packages
	var installTargets []*PackageInstallTarget
	for _, pkg := range packages {
		if !pypiIsRegistrySpec(pkg) {
			continue
		}

		packageName, version, err := pypiParsePackageInfo(pkg)
		if err != nil {
			return nil, ErrFailedToParsePackage.Wrap(err)
		}

		isExplicit := version != ""

		version, err = pypiGetMatchingVersion(packageName, version)
		if err != nil {
			return nil, ErrFailedToResolveVersion.Wrap(err)
		}

		installTargets = append(installTargets, &PackageInstallTarget{
			PackageVersion: &packagev1.PackageVersion{
				Package: &packagev1.Package{
					Ecosystem: packagev1.Ecosystem_ECOSYSTEM_PYPI,
					Name:      packageName,
				},
				Version: version,
			},
			IsExplicitVersion: isExplicit,
		})
	}

	return &ParsedCommand{
		Command:           command,
		InstallTargets:    installTargets,
		IsManifestInstall: isManifestInstall,
	}, nil
}

type uvCommandParser struct {
	config PypiPackageManagerConfig
}

func NewUVCommandParser(config PypiPackageManagerConfig) pypiCommandParser {
	return &uvCommandParser{
		config: config,
	}
}

func (u *uvCommandParser) ParseCommand(args []string) (*ParsedCommand, error) {
	// Remove 'uv' if it's the first argument
	if len(args) > 0 && args[0] == "uv" {
		args = args[1:]
	}

	command := Command{Exe: u.config.CommandName, Args: args}
	if len(args) < 1 {
		return &ParsedCommand{Command: command}, nil
	}

	// Handle uv sync command (installs from uv.lock)
	if args[0] == "sync" {
		return &ParsedCommand{
			Command:           command,
			InstallTargets:    nil,
			IsManifestInstall: true,
		}, nil
	}

	// Handles pip sync command (installs from requirements.txt style files)
	if len(args) >= 3 && args[0] == "pip" && args[1] == "sync" {
		return &ParsedCommand{
			Command:           command,
			InstallTargets:    nil,
			IsManifestInstall: true,
		}, nil
	}

	// `uv python` installs interpreter builds. Those builds are not PyPI packages.
	// The parser returns before the PyPI lookup when the subcommand is python.
	// uv add, uv pip install and uv tool install still resolve packages.
	if uvArgsArePythonToolchain(args) {
		return &ParsedCommand{Command: command}, nil
	}

	// Find the install command. Values of global options are not commands.
	// `uv --directory add add flask` installs flask.
	var installCmdIndex = -1
	searchFrom := 0
	for searchFrom < len(args) {
		idx, arg := uvPositional(args, searchFrom)
		if idx < 0 {
			break
		}
		if slices.Contains(u.config.InstallCommands, arg) {
			installCmdIndex = idx
			break
		}
		searchFrom = idx + 1
	}

	if installCmdIndex == -1 {
		for _, arg := range args {
			if slices.Contains(u.config.NonDownloadCommands, arg) {
				return &ParsedCommand{Command: command, IsKnownNonDownloadCommand: true}, nil
			}
		}

		return &ParsedCommand{Command: command}, nil
	}

	// Extract arguments after the install command
	installArgs := args[installCmdIndex+1:]

	// Set up flag parsing
	flagSet := pflag.NewFlagSet("uv", pflag.ContinueOnError)
	flagSet.SetOutput(io.Discard)
	flagSet.ParseErrorsAllowlist.UnknownFlags = true

	var manifestFiles []string

	registerBoolFlags(flagSet, u.config.InstallBoolFlags)
	flagSet.StringArrayVarP(&manifestFiles, "requirement", "r", nil, "Install from requirement file")

	err := flagSet.Parse(installArgs)
	if err != nil {
		return &ParsedCommand{Command: command}, nil
	}

	packages := flagSet.Args()

	// Determine if this is a manifest install
	isManifestInstall := len(manifestFiles) > 0

	var installTargets []*PackageInstallTarget
	for _, pkg := range packages {
		if !pypiIsRegistrySpec(pkg) {
			continue
		}

		packageName, version, err := pypiParsePackageInfo(pkg)
		if err != nil {
			return nil, ErrFailedToParsePackage.Wrap(err)
		}

		isExplicit := version != ""

		version, err = pypiGetMatchingVersion(packageName, version)
		if err != nil {
			return nil, ErrFailedToResolveVersion.Wrap(err)
		}

		installTargets = append(installTargets, &PackageInstallTarget{
			PackageVersion: &packagev1.PackageVersion{
				Package: &packagev1.Package{
					Ecosystem: packagev1.Ecosystem_ECOSYSTEM_PYPI,
					Name:      packageName,
				},
				Version: version,
			},
			IsExplicitVersion: isExplicit,
		})
	}

	return &ParsedCommand{
		Command:           command,
		InstallTargets:    installTargets,
		IsManifestInstall: isManifestInstall,
	}, nil
}

// uvGlobalValueFlags are uv-wide options that consume the next argument.
// The value is not a subcommand. `uv --directory tool python install 3.14`
// is the python subcommand.
var uvGlobalValueFlags = map[string]bool{
	"--allow-insecure-host": true,
	"--cache-dir":           true,
	"--color":               true,
	"--config-file":         true,
	"--directory":           true,
	"--preview-feature":     true,
	"--preview-features":    true,
	"--project":             true,
	"--python-fetch":        true,
	"--python-preference":   true,
	"--trusted-host":        true,
}

// uvArgsArePythonToolchain reports that the uv subcommand is python.
// Option values are not subcommands. uv pip, uv tool and uv add are not python.
func uvArgsArePythonToolchain(args []string) bool {
	_, subcmd := uvPositional(args, 0)
	return subcmd == "python"
}

// uvPositional returns the next argument that is not a flag and not the value
// of a uv global option.
func uvPositional(args []string, start int) (int, string) {
	for i := start; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			if flag, _, hasValue := strings.Cut(arg, "="); uvGlobalValueFlags[flag] && !hasValue {
				i++
			}
			continue
		}
		return i, arg
	}
	return -1, ""
}

type poetryCommandParser struct {
	config PypiPackageManagerConfig
}

func NewPoetryCommandParser(config PypiPackageManagerConfig) pypiCommandParser {
	return &poetryCommandParser{
		config: config,
	}
}

func (p *poetryCommandParser) ParseCommand(args []string) (*ParsedCommand, error) {
	// Remove 'poetry' if it's the first argument
	if len(args) > 0 && args[0] == "poetry" {
		args = args[1:]
	}

	command := Command{Exe: p.config.CommandName, Args: args}
	if len(args) < 1 {
		return &ParsedCommand{Command: command}, nil
	}

	if len(args) > 0 && args[0] == "install" {
		return &ParsedCommand{
			Command:           command,
			IsManifestInstall: true,
			InstallTargets:    nil,
		}, nil
	}

	// Find the install command position
	var installCmdIndex = -1
	for idx, arg := range args {
		if slices.Contains(p.config.InstallCommands, arg) {
			installCmdIndex = idx
			break
		}
	}

	if installCmdIndex == -1 {
		return &ParsedCommand{Command: command, IsKnownNonDownloadCommand: IsFirstNonFlagArgInList(args, p.config.NonDownloadCommands)}, nil
	}

	// Extract arguments after the install command
	installArgs := args[installCmdIndex+1:]

	// Set up flag parsing
	flagSet := pflag.NewFlagSet("poetry", pflag.ContinueOnError)
	flagSet.ParseErrorsAllowlist.UnknownFlags = true
	flagSet.SetOutput(io.Discard)
	registerBoolFlags(flagSet, p.config.InstallBoolFlags)

	err := flagSet.Parse(installArgs)
	if err != nil {
		return &ParsedCommand{Command: command}, nil
	}

	packages := flagSet.Args()

	var installTargets []*PackageInstallTarget
	for _, pkg := range packages {
		if !pypiIsNamedSpec(pkg) {
			continue
		}

		// Convert Poetry version constraints (^, ~, *) to standard format
		convertedPkg, err := pypiConvertPoetryVersionConstraints(pkg)
		if err != nil {
			return nil, ErrFailedToParsePackage.Wrap(err)
		}

		packageName, version, err := pypiParsePackageInfo(convertedPkg)
		if err != nil {
			return nil, ErrFailedToParsePackage.Wrap(err)
		}

		isExplicit := version != ""

		version, err = pypiGetMatchingVersion(packageName, version)
		if err != nil {
			return nil, ErrFailedToResolveVersion.Wrap(err)
		}

		installTargets = append(installTargets, &PackageInstallTarget{
			PackageVersion: &packagev1.PackageVersion{
				Package: &packagev1.Package{
					Ecosystem: packagev1.Ecosystem_ECOSYSTEM_PYPI,
					Name:      packageName,
				},
				Version: version,
			},
			IsExplicitVersion: isExplicit,
		})
	}

	return &ParsedCommand{
		Command:           command,
		InstallTargets:    installTargets,
		IsManifestInstall: false,
	}, nil
}

// pypiIsNamedSpec excludes empty, URL, VCS and explicit local path arguments.
func pypiIsNamedSpec(spec string) bool {
	if spec == "" {
		return false
	}

	if strings.Contains(spec, "://") || strings.HasPrefix(spec, "git+") || strings.HasPrefix(spec, "file:") {
		return false
	}

	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "~") || strings.Contains(spec, "/") {
		return false
	}

	return true
}

// pypiIsRegistrySpec also excludes bare archive filenames for pip, uv and uvx.
func pypiIsRegistrySpec(spec string) bool {
	if !pypiIsNamedSpec(spec) {
		return false
	}

	// pip accepts extras on an archive file, for example "pkg.whl[security]".
	filename := spec
	if i := strings.LastIndex(spec, "["); i != -1 && strings.HasSuffix(spec, "]") {
		filename = spec[:i]
	}

	filename = strings.ToLower(filename)
	for _, ext := range []string{
		".whl", ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz",
		".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma",
	} {
		if strings.HasSuffix(filename, ext) {
			return false
		}
	}

	return true
}

// pypiParsePackageInfo parses a python package installation specification,
// separating the package name from version constraints and stripping extras.
// Example: "django[mysql,redis]>=3.0" returns ("django", ">=3.0", nil)
func pypiParsePackageInfo(input string) (packageName, version string, err error) {
	if input == "" {
		return "", "", fmt.Errorf("package info cannot be empty")
	}

	input = strings.TrimSpace(input)

	// Strip any extras (e.g. "[all]") so they never leak into the package name
	openBracket := strings.Index(input, "[")
	closeBracket := strings.Index(input, "]")

	if openBracket != -1 && closeBracket != -1 && openBracket < closeBracket {
		input = input[:openBracket] + input[closeBracket+1:]
	} else if (openBracket != -1 && closeBracket == -1) || (openBracket == -1 && closeBracket != -1) {
		return "", "", fmt.Errorf("mismatched brackets in input '%s'", input)
	}

	// Python package version specifiers are typically separated by one of:
	// '==', '>=', '<=', '!=', '>', '<', '~=', or direct comma separated list
	operators := []string{"==", ">=", "<=", "!=", ">", "<", "~="}
	index := -1

	// Find the earliest operator occurrence
	for _, op := range operators {
		i := strings.Index(input, op)
		if i != -1 && (index == -1 || i < index) {
			index = i
		}
	}

	if index == -1 {
		// No operator found, whole input is package name, no version
		return strings.TrimSpace(input), "", nil
	}

	packageName = strings.TrimSpace(input[:index])
	version = strings.TrimSpace(input[index:])

	if packageName == "" {
		return "", "", fmt.Errorf("invalid package name in input '%s'", input)
	}

	return packageName, version, nil
}

// pypiConvertPoetryVersionConstraints converts Poetry's caret (^) and tilde (~) version constraints
// to equivalent version ranges. It preserves extras and package names exactly.
// Examples:
//   - "django[mysql]^3.0" -> "django[mysql]>=3.0,<4.0.0"
//   - "requests@*" -> "requests>=0.0.0"
//   - "flask@1.2.*" -> "flask>=1.2.0,<1.3.0"
//   - "pendulum>=2.0.0" -> "pendulum>=2.0.0" (unchanged)
func pypiConvertPoetryVersionConstraints(packageStr string) (string, error) {
	if packageStr == "" {
		return "", fmt.Errorf("package string cannot be empty")
	}

	packageStr = strings.TrimSpace(packageStr)

	// Return early is the package name is not valid
	if strings.HasPrefix(packageStr, "@") || strings.HasPrefix(packageStr, "^") ||
		strings.HasPrefix(packageStr, "~") || regexp.MustCompile(`^[\d.*]`).MatchString(packageStr) {
		return "", fmt.Errorf("invalid package specification: '%s' appears to be a version constraint without a package name", packageStr)
	}

	// Regex to match package with optional extras and Poetry constraints
	// Matches: packagename[extras]@^version, packagename[extras]^version, or packagename[extras]@*
	poetryConstraintRegex := regexp.MustCompile(`^([a-zA-Z0-9._-]+(?:\[[^\]]*\])?)(?:@)?([~^]|\*|[\d.]+\*)(.*)$`)

	matches := poetryConstraintRegex.FindStringSubmatch(packageStr)
	if len(matches) != 4 {
		return packageStr, nil
	}

	packageName := matches[1]
	operator := matches[2]
	version := matches[3]

	// Convert based on operator type
	var convertedRange string
	if operator == "^" {
		convertedRange = pypiConvertCaretConstraint(version)
	} else if operator == "~" {
		convertedRange = pypiConvertTildeConstraint(version)
	} else if operator == "*" || strings.HasSuffix(operator, "*") {
		// For wildcards, the operator contains the full wildcard pattern
		convertedRange = pypiConvertWildcardConstraint(operator)
	}

	if convertedRange == "" {
		return "", fmt.Errorf("invalid version constraint: %s%s", operator, version)
	}

	return packageName + convertedRange, nil
}

// pypiConvertCaretConstraint converts caret (^) version constraints to equivalent ranges
// Examples:
//   - "1.2.3" -> ">=1.2.3,<2.0.0"
//   - "0.2.3" -> ">=0.2.3,<0.3.0" (special case for major version 0)
//   - "0.0.3" -> ">=0.0.3,<0.0.4" (special case for major and minor version 0)
func pypiConvertCaretConstraint(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) < 1 {
		return "" // invalid
	}

	// Pad with zeros if needed (e.g., "1.2" -> "1.2.0")
	for len(parts) < 3 {
		parts = append(parts, "0")
	}

	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return "" // invalid major version
	}

	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return "" // invalid minor version
	}

	patch, err := strconv.Atoi(parts[2])
	if err != nil {
		return "" // invalid patch version
	}

	// Special cases for version 0.x.x
	if major == 0 {
		if minor == 0 {
			// ^0.0.x -> >=0.0.x,<0.0.(x+1)
			return fmt.Sprintf(">=0.0.%d,<0.0.%d", patch, patch+1)
		}
		// ^0.x.y -> >=0.x.y,<0.(x+1).0
		return fmt.Sprintf(">=0.%d.%d,<0.%d.0", minor, patch, minor+1)
	}

	// ^x.y.z -> >=x.y.z,<(x+1).0.0
	// Reconstruct the original version with proper formatting
	originalVersion := strings.Join(parts, ".")
	return fmt.Sprintf(">=%s,<%d.0.0", originalVersion, major+1)
}

// pypiConvertTildeConstraint converts tilde (~) version constraints to equivalent ranges
// Examples:
//   - "1.2.3" -> ">=1.2.3,<1.3.0"
//   - "1.2" -> ">=1.2.0,<1.3.0"
//   - "1" -> ">=1.0.0,<2.0.0"
func pypiConvertTildeConstraint(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) < 1 {
		return "" // invalid
	}

	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return "" // invalid major version
	}

	switch len(parts) {
	case 1:
		// ~1 -> >=1.0.0,<2.0.0
		return fmt.Sprintf(">=%s.0.0,<%d.0.0", version, major+1)
	case 2:
		// ~1.2 -> >=1.2.0,<1.3.0
		minor, err := strconv.Atoi(parts[1])
		if err != nil {
			return "" // invalid minor version
		}
		return fmt.Sprintf(">=%s.0,<%d.%d.0", version, major, minor+1)
	default:
		// ~1.2.3 -> >=1.2.3,<1.3.0
		minor, err := strconv.Atoi(parts[1])
		if err != nil {
			return "" // invalid minor version
		}
		return fmt.Sprintf(">=%s,<%d.%d.0", version, major, minor+1)
	}
}

func pypiConvertCompatibleRelease(version string) string {
	if !strings.HasPrefix(version, "~=") {
		return version
	}

	version = strings.TrimPrefix(version, "~=")
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return "" // invalid
	}

	switch len(parts) {
	case 2:
		// ~=X.Y case, increment major version: ~=2.1 -> >=2.1,<3.0
		major := parts[0]
		nextMajor, _ := strconv.Atoi(major)
		nextMajor += 1
		return fmt.Sprintf(">=%s,<%d.0", version, nextMajor)

	case 3:
		// ~=X.Y.Z case, increment minor version: ~=2.1.5 -> >=2.1.5,<2.2.0
		major := parts[0]
		minor := parts[1]
		nextMinor, _ := strconv.Atoi(minor)
		nextMinor += 1
		return fmt.Sprintf(">=%s,<%s.%d.0", version, major, nextMinor)

	default:
		// ~=X.Y.Z.W[.more] case, increment second-to-last component
		// ~=2.1.5.2 -> >=2.1.5.2,<2.1.6
		incIndex := len(parts) - 2
		upperBoundParts := make([]string, incIndex+1)
		copy(upperBoundParts, parts[:incIndex+1])

		increment, _ := strconv.Atoi(upperBoundParts[incIndex])
		increment++
		upperBoundParts[incIndex] = strconv.Itoa(increment)

		upperBound := strings.Join(upperBoundParts, ".")
		return fmt.Sprintf(">=%s,<%s", version, upperBound)
	}
}

// pypiConvertWildcardConstraint converts wildcard (*) version constraints to equivalent ranges
// Examples:
//   - "*" -> ">=0.0.0"
//   - "1.*" -> ">=1.0.0,<2.0.0"
//   - "1.2.*" -> ">=1.2.0,<1.3.0"
func pypiConvertWildcardConstraint(wildcard string) string {
	if wildcard == "*" {
		return ">=0.0.0"
	}

	// Remove trailing .* to get the base version
	if !strings.HasSuffix(wildcard, ".*") {
		return "" // invalid wildcard format
	}

	baseVersion := strings.TrimSuffix(wildcard, ".*")
	parts := strings.Split(baseVersion, ".")

	// Validate that all parts are numeric
	for _, part := range parts {
		if _, err := strconv.Atoi(part); err != nil {
			return "" // invalid version part
		}
	}

	// Normalize to 3 parts and create range
	switch len(parts) {
	case 1:
		// 1.* -> >=1.0.0,<2.0.0
		major, _ := strconv.Atoi(parts[0])
		return fmt.Sprintf(">=%d.0.0,<%d.0.0", major, major+1)
	case 2:
		// 1.2.* -> >=1.2.0,<1.3.0
		major, _ := strconv.Atoi(parts[0])
		minor, _ := strconv.Atoi(parts[1])
		return fmt.Sprintf(">=%d.%d.0,<%d.%d.0", major, minor, major, minor+1)
	default:
		return "" // unsupported wildcard format
	}
}
