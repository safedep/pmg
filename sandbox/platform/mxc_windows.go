//go:build windows

package platform

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/dry/utils"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/sandbox"
	"golang.org/x/sys/windows"
)

const (
	mxcExecutable   = "wxc-exec.exe"
	mxcBinDirEnv    = "MXC_BIN_DIR"
	mxcConfigEnv    = "MXC_CONFIG_BASE64"
	mxcRequiredTier = "base-container"
	mxcProbeTimeout = 15 * time.Second
	mxcDocs         = "See https://github.com/safedep/pmg/blob/main/docs/windows-support.md#sandbox-with-mxc"

	// Windows limits one environment variable to 32767 characters.
	mxcMaxConfigLen = 32767 - len(mxcConfigEnv) - 2
)

type mxcRequest struct {
	Version       string            `json:"version"`
	Containment   string            `json:"containment"`
	Process       mxcProcess        `json:"process"`
	Filesystem    mxcFilesystem     `json:"filesystem"`
	Network       mxcNetwork        `json:"network"`
	RuntimeConfig *mxcRuntimeConfig `json:"runtimeConfig,omitempty"`
	UI            mxcUI             `json:"ui"`
}

type mxcProcess struct {
	CommandLine string   `json:"commandLine"`
	Cwd         string   `json:"cwd"`
	Env         []string `json:"env"`
}

type mxcFilesystem struct {
	ReadWrite []string `json:"readwritePaths"`
	ReadOnly  []string `json:"readonlyPaths"`
	Denied    []string `json:"deniedPaths"`
}

type mxcNetwork struct {
	Egress  mxcEgress  `json:"egress"`
	Ingress mxcIngress `json:"ingress"`
}

type mxcEgress struct {
	Default string `json:"default"`
}

type mxcIngress struct {
	Default      string `json:"default"`
	HostLoopback string `json:"hostLoopback"`
}

type mxcRuntimeConfig struct {
	NetworkProxy string `json:"networkProxy"`
}

// mxcUI leaves Disable false, because PowerShell and Python do not start
// without UI access.
type mxcUI struct {
	Disable   bool   `json:"disable"`
	Clipboard string `json:"clipboard"`
	Injection bool   `json:"injection"`
}

type mxcSandbox struct {
	binary string
	probe  func(binary string) error
	tmpDir string
	pins   []windows.Handle
}

func newMXCSandbox() (*mxcSandbox, error) {
	binary, err := findMXC()
	if err != nil {
		return nil, mxcUnavailable("MXC is turned on, but PMG cannot find "+mxcExecutable,
			"Install MXC outside of your projects. Then set "+mxcBinDirEnv+" to its bin directory.", err)
	}
	return &mxcSandbox{binary: binary, probe: probeMXC}, nil
}

// Check reports whether MXC can enforce a policy on this machine. Execute
// repeats the check with the writable directories of its policy.
func (m *mxcSandbox) Check() error { return m.check(nil) }

// check starts wxc-exec for the first time, so it checks the location first.
func (m *mxcSandbox) check(writable []string) error {
	binary, err := resolveMXC(m.binary, writable)
	if err != nil {
		return mxcUnavailable(fmt.Sprintf("PMG does not start %s, because %v", m.binary, err),
			"Move MXC to a directory outside of your projects, the temporary directory and the package caches. Then set "+mxcBinDirEnv+" to its bin directory.", err)
	}
	if err := m.probe(binary); err != nil {
		return mxcUnavailable("MXC cannot enforce the sandbox on this machine",
			"Install the latest Windows 11 updates. MXC needs build 26100.9278, 26200.9278, 26300.9550, 28000.2804 or later.", err)
	}
	m.binary = binary
	return nil
}

func mxcUnavailable(message, help string, err error) error {
	return usefulerror.NewUsefulError().
		WithCode(errcodes.InvalidArgument).
		WithHumanError(message).
		WithHelp(help).
		WithAdditionalHelp(mxcDocs).
		Wrap(fmt.Errorf("%s: %w", message, err))
}

// findMXC does not search PATH, because PATH can hold a directory that a
// package can write to, such as node_modules\.bin.
func findMXC() (string, error) {
	dir := os.Getenv(mxcBinDirEnv)
	if dir == "" {
		return "", fmt.Errorf("%s is not set", mxcBinDirEnv)
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("%s is not an absolute path: %s", mxcBinDirEnv, dir)
	}
	path := filepath.Join(dir, mxcArch(), mxcExecutable)
	if !isRegularFile(path) {
		return "", fmt.Errorf("%s does not exist", path)
	}
	return path, nil
}

// resolveMXC returns the path of wxc-exec without links. It fails when a
// command can write to the program, or to a link that leads to it. A package
// could then replace the program that starts the sandbox.
func resolveMXC(path string, writable []string) (string, error) {
	final, err := finalPath(path)
	if err != nil {
		return "", fmt.Errorf("PMG cannot resolve its path: %w", err)
	}
	if strings.HasPrefix(final, `\\`) {
		return "", errors.New("it is on a network share")
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("PMG cannot resolve the working directory: %w", err)
	}
	roots := append([]string{cwd, os.TempDir()}, writable...)
	for _, cache := range mxcDefaultDirs {
		if base := os.Getenv(cache.base); filepath.IsAbs(base) {
			roots = append(roots, filepath.Join(base, cache.dir))
		}
	}

	paths := pathResolver{}
	for _, root := range roots {
		root = paths.resolve(root)
		if pathWithin(final, root) || paths.crossesAny(path, []string{root}) {
			return "", fmt.Errorf("a command can write to %s", root)
		}
	}
	return final, nil
}

// mxcArch names the MXC directory for the machine and not for pmg, because
// the x64 build of pmg also runs on ARM64.
func mxcArch() string {
	var process, native uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &native); err != nil {
		log.Warnf("failed to read the machine architecture, using x64: %v", err)
	}
	const imageFileMachineARM64 = 0xaa64
	if native == imageFileMachineARM64 {
		return "arm64"
	}
	return "x64"
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func probeMXC(binary string) error {
	ctx, cancel := context.WithTimeout(context.Background(), mxcProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binary, "--probe")
	cmd.Dir = filepath.Dir(binary)
	// A process that MXC leaves behind can keep the output open. Without this,
	// PMG would wait for that process, also after the timeout.
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("%s --probe failed: %w", binary, err)
	}
	return checkMXCProbe(out)
}

// checkMXCProbe accepts only the tier that enforces every path rule. MXC can
// ignore read-only and denied paths on the other tiers.
func checkMXCProbe(out []byte) error {
	var probe struct {
		Tier string `json:"tier"`
	}
	if err := json.Unmarshal(out, &probe); err != nil {
		return fmt.Errorf("failed to read the MXC probe result: %w", err)
	}
	if probe.Tier != mxcRequiredTier {
		return fmt.Errorf("MXC reports the isolation tier %q and PMG requires %q", probe.Tier, mxcRequiredTier)
	}
	return nil
}

// Execute changes cmd to run through wxc-exec. The caller runs cmd.
func (m *mxcSandbox) Execute(_ context.Context, cmd *exec.Cmd, policy *sandbox.SandboxPolicy, rt *sandbox.ExecutionContext) (*sandbox.ExecutionResult, error) {
	if err := m.wrap(cmd, policy, rt); err != nil {
		if closeErr := m.Close(); closeErr != nil {
			log.Warnf("failed to clean up the MXC sandbox: %v", closeErr)
		}
		return nil, err
	}
	return sandbox.NewExecutionResult(sandbox.WithExecutionResultSandbox(m)), nil
}

func (m *mxcSandbox) wrap(cmd *exec.Cmd, policy *sandbox.SandboxPolicy, rt *sandbox.ExecutionContext) error {
	network, runtimeConfig, err := mxcNetworkRules(policy, rt)
	if err != nil {
		return err
	}

	cwd := cmd.Dir
	if cwd == "" {
		if cwd, err = os.Getwd(); err != nil {
			return fmt.Errorf("failed to resolve the working directory: %w", err)
		}
	}

	// The user's TEMP holds files of other programs, so ${TMPDIR} names a
	// directory of this run. Windows sets TEMP and TMP to another private
	// directory.
	tmpDir, err := os.MkdirTemp("", "pmg-mxc-")
	if err != nil {
		return fmt.Errorf("failed to create a temporary directory: %w", err)
	}
	m.tmpDir = canonicalPath(tmpDir)
	env := mxcEnv(cmd.Env, m.tmpDir)

	rules, err := newMXCRules(policy, mxcHost{cwd: cwd, tmpDir: m.tmpDir, program: cmd.Path, env: env})
	if err != nil {
		return err
	}
	if err := m.check(rules.allowWrite); err != nil {
		return err
	}
	env = rules.host.env
	filesystem, pinned := rules.filesystem()
	if err := m.pin(pinned); err != nil {
		return err
	}

	commandLine, err := mxcCommandLine(cmd)
	if err != nil {
		return err
	}
	config, err := json.Marshal(mxcRequest{
		Version:       "1.0.0",
		Containment:   "processcontainer",
		Process:       mxcProcess{CommandLine: commandLine, Cwd: canonicalPath(cwd), Env: env},
		Filesystem:    filesystem,
		Network:       network,
		RuntimeConfig: runtimeConfig,
		UI:            mxcUI{Clipboard: "none"},
	})
	if err != nil {
		return fmt.Errorf("failed to encode the MXC request: %w", err)
	}

	// The request holds the environment of the command. An environment
	// variable keeps it off the command line and out of files.
	encoded := base64.StdEncoding.EncodeToString(config)
	if len(encoded) > mxcMaxConfigLen {
		return mxcPolicyError(fmt.Sprintf("the request has %d characters and the limit is %d", len(encoded), mxcMaxConfigLen),
			"Run the command with fewer environment variables, or in a project with fewer credential files.")
	}

	log.Debugf("MXC sandbox: %d writable, %d read-only and %d denied paths",
		len(filesystem.ReadWrite), len(filesystem.ReadOnly), len(filesystem.Denied))

	// The request names the working directory of the command. Windows searches
	// the directory of wxc-exec itself for programs and libraries.
	cmd.Dir = filepath.Dir(m.binary)
	cmd.Path = m.binary
	cmd.Args = []string{m.binary, "--config-env"}
	cmd.Env = append(env, mxcConfigEnv+"="+encoded)
	cmd.SysProcAttr = nil
	return nil
}

// pin holds each directory open without FILE_SHARE_DELETE. An MXC rule
// follows the path name, so the directory must keep its name during the run.
func (m *mxcSandbox) pin(dirs []string) error {
	for _, dir := range dirs {
		name, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return fmt.Errorf("failed to hold the name of %s: %w", dir, err)
		}
		handle, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return fmt.Errorf("failed to hold the name of %s: %w", dir, err)
		}
		m.pins = append(m.pins, handle)
	}
	return nil
}

func (m *mxcSandbox) Name() sandbox.DriverName { return sandbox.DriverMXC }

// IsAvailable is always true, because newMXCSandbox fails without wxc-exec and
// Execute fails when wxc-exec cannot enforce the policy.
func (m *mxcSandbox) IsAvailable() bool { return true }

func (m *mxcSandbox) Close() error {
	var errs []error
	for _, handle := range m.pins {
		errs = append(errs, windows.CloseHandle(handle))
	}
	m.pins = nil

	if m.tmpDir != "" {
		errs = append(errs, os.RemoveAll(m.tmpDir))
		m.tmpDir = ""
	}
	return errors.Join(errs...)
}

// mxcNetworkRules turns the network on or off, or confines it to the port of
// the PMG proxy. The proxy applies the host rules, as on the other drivers.
func mxcNetworkRules(policy *sandbox.SandboxPolicy, rt *sandbox.ExecutionContext) (mxcNetwork, *mxcRuntimeConfig, error) {
	if _, err := sandbox.ValidateNetworkLockdown(policy, rt); err != nil {
		return mxcNetwork{}, nil, err
	}

	network := mxcNetwork{
		Egress:  mxcEgress{Default: "deny"},
		Ingress: mxcIngress{Default: "deny", HostLoopback: "deny"},
	}
	switch {
	case utils.SafelyGetValue(policy.NetworkViaProxyOnly):
		// MXC requires both ingress settings to reach a proxy on the host. It
		// limits outbound connections to the port of the proxy. It does not
		// limit inbound connections from the private network.
		if !utils.SafelyGetValue(policy.AllowNetworkBind) {
			return mxcNetwork{}, nil, mxcPolicyError("with network_via_proxy_only, other machines on a private network can connect to a port that the command opens",
				"Set allow_network_bind: true in the profile to accept this.")
		}
		network.Ingress = mxcIngress{Default: "allow", HostLoopback: "allow"}
		return network, &mxcRuntimeConfig{NetworkProxy: "http://" + rt.ProxyAddr}, nil
	case len(policy.Network.AllowOutbound) > 0:
		network.Egress.Default = "allow"
		network.Ingress.HostLoopback = "allow"
	}
	return network, nil, nil
}

// mxcEnv folds names that differ only in case, because Windows reads one of
// them. The last one wins, as in os/exec.
func mxcEnv(env []string, tmpDir string) []string {
	env = append(slices.Clone(env), "TEMP="+tmpDir, "TMP="+tmpDir, "TMPDIR="+tmpDir)

	index := make(map[string]int, len(env))
	out := make([]string, 0, len(env))
	for _, entry := range env {
		name, _, ok := strings.Cut(entry, "=")
		if !ok || name == "" || strings.EqualFold(name, mxcConfigEnv) {
			continue
		}
		key := strings.ToUpper(name)
		if i, seen := index[key]; seen {
			out[i] = entry
			continue
		}
		index[key] = len(out)
		out = append(out, entry)
	}
	return out
}

func envValue(env []string, name string) string {
	for _, entry := range env {
		if key, value, _ := strings.Cut(entry, "="); strings.EqualFold(key, name) {
			return value
		}
	}
	return ""
}

func mxcCommandLine(cmd *exec.Cmd) (string, error) {
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.CmdLine != "" {
		return cmd.SysProcAttr.CmdLine, nil
	}

	var args []string
	if len(cmd.Args) > 1 {
		args = cmd.Args[1:]
	}
	if ext := strings.ToLower(filepath.Ext(cmd.Path)); ext == ".cmd" || ext == ".bat" {
		return batchCommandLine(cmd.Path, args)
	}
	return windows.ComposeCommandLine(append([]string{cmd.Path}, args...)), nil
}

var batchPlainArg = regexp.MustCompile(`^[A-Za-z0-9_@:./\\+-]+$`)

// batchCommandLine builds the cmd.exe line that starts a batch file. Quotes
// keep & | < > ^ as text, and %%cd:~,% expands to one % sign.
func batchCommandLine(path string, args []string) (string, error) {
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", fmt.Errorf("failed to resolve the system directory: %w", err)
	}

	percent := strings.NewReplacer(`%`, `%%cd:~,%`)
	var line strings.Builder
	line.WriteString(`"` + filepath.Join(systemDir, "cmd.exe") + `" /d /e:on /s /v:off /c ""` + percent.Replace(path) + `"`)
	for _, arg := range args {
		if strings.ContainsAny(arg, "\"\r\n\x00") {
			message := fmt.Sprintf("PMG cannot pass an argument with a quote or a line break to %s in the MXC sandbox", filepath.Base(path))
			return "", usefulerror.NewUsefulError().
				WithCode(errcodes.InvalidArgument).
				WithHumanError(message).
				WithHelp("Remove the character from the argument.").
				Wrap(errors.New(message))
		}
		line.WriteString(" ")
		if batchPlainArg.MatchString(arg) {
			line.WriteString(arg)
			continue
		}
		// A backslash before the closing quote would escape it.
		trailing := len(arg) - len(strings.TrimRight(arg, `\`))
		line.WriteString(`"` + percent.Replace(arg) + strings.Repeat(`\`, trailing) + `"`)
	}
	line.WriteString(`"`)
	return line.String(), nil
}
