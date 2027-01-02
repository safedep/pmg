//go:build windows

package platform

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/safedep/dry/utils"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/sandbox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	mxcTestArgsEnv = "PMG_MXC_TEST_ARGS_FILE"
	mxcTestDummy   = "dummy-value-for-tests"
	// mxcTestLeaveEnv makes this program leave a process behind that keeps the output open.
	mxcTestLeaveEnv = "PMG_MXC_TEST_LEAVE_PROCESS"
)

func TestMain(m *testing.M) {
	if file := os.Getenv(mxcTestArgsEnv); file != "" {
		data, err := json.Marshal(os.Args[1:])
		if err == nil {
			err = os.WriteFile(file, data, 0o600)
		}
		if err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	if os.Getenv(mxcTestLeaveEnv) != "" {
		cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "ping.exe"), "-n", "15", "127.0.0.1")
		cmd.Stdout = os.Stdout
		if err := cmd.Start(); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// mxcTestProject returns an empty project below a home directory of its own.
func mxcTestProject(t *testing.T) (project, home string) {
	t.Helper()
	root := canonicalPath(t.TempDir())
	home = filepath.Join(root, "home")
	project = filepath.Join(home, "work", "project")
	require.NoError(t, os.MkdirAll(project, 0o755))
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("PATH", filepath.Join(os.Getenv("SystemRoot"), "System32"))
	t.Setenv("TMP", filepath.Join(root, "tmp"))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp"), 0o755))
	t.Chdir(project)
	return project, home
}

func mxcTestFile(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(parts...)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(mxcTestDummy), 0o600))
	return path
}

// mxcTestLink creates a junction, which needs no special right.
func mxcTestLink(t *testing.T, link, target string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(link), 0o755))
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", "mklink", "/J", link, target).CombinedOutput()
	require.NoError(t, err, string(out))
}

// mxcTestSandbox returns a sandbox that does not start binary. started holds
// each path that PMG would start for the check.
func mxcTestSandbox(t *testing.T, binary string) (sb *mxcSandbox, started *[]string) {
	t.Helper()
	started = &[]string{}
	return &mxcSandbox{binary: binary, probe: func(path string) error {
		*started = append(*started, path)
		return nil
	}}, started
}

func mxcTestProfile(t *testing.T, name string) *sandbox.SandboxPolicy {
	t.Helper()
	registry, err := sandbox.NewProfileRegistry()
	require.NoError(t, err)
	policy, err := registry.GetProfile(name)
	require.NoError(t, err)
	return policy
}

func mxcTestRules(t *testing.T, policy *sandbox.SandboxPolicy, project string) (*mxcRules, error) {
	t.Helper()
	tmpDir := filepath.Join(project, "..", "tmp")
	require.NoError(t, os.MkdirAll(tmpDir, 0o755))
	return newMXCRules(policy, mxcHost{cwd: project, tmpDir: canonicalPath(tmpDir), env: os.Environ()})
}

func TestMXCProbeDoesNotWaitForAnotherProcess(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	t.Setenv(mxcTestLeaveEnv, "1")
	started := time.Now()
	assert.ErrorIs(t, probeMXC(self), exec.ErrWaitDelay)
	assert.Less(t, time.Since(started), 10*time.Second)
}

func TestMXCNeedsOptIn(t *testing.T) {
	cfg := config.Get()
	previous := cfg.Config.Sandbox
	t.Cleanup(func() { cfg.Config.Sandbox = previous })
	t.Setenv(mxcBinDirEnv, t.TempDir())

	cfg.Config.Sandbox.Enabled = true
	cfg.Config.Sandbox.MXC = false
	assert.False(t, Supported())
	_, err := NewSandbox()
	require.Error(t, err)
	assert.NotContains(t, err.Error(), mxcExecutable)

	cfg.Config.Sandbox.MXC = true
	assert.True(t, Supported())
	_, err = NewSandbox()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "PMG cannot find "+mxcExecutable)
}

func TestFindMXCUsesOnlyItsVariable(t *testing.T) {
	_, home := mxcTestProject(t)
	installed := mxcTestFile(t, home, "mxc", mxcArch(), mxcExecutable)

	t.Setenv("PATH", filepath.Dir(installed))
	t.Setenv(mxcBinDirEnv, "")
	_, err := findMXC()
	require.ErrorContains(t, err, "MXC_BIN_DIR is not set")

	t.Setenv(mxcBinDirEnv, "mxc")
	_, err = findMXC()
	require.ErrorContains(t, err, "not an absolute path")

	t.Setenv(mxcBinDirEnv, filepath.Join(home, "mxc"))
	path, err := findMXC()
	require.NoError(t, err)
	assert.Equal(t, installed, path)
}

func TestMXCDoesNotStartFromAWritableDirectory(t *testing.T) {
	project, home := mxcTestProject(t)
	installed := mxcTestFile(t, home, "mxc", mxcExecutable)
	inProject := mxcTestFile(t, project, "node_modules", ".bin", mxcExecutable)
	inTools := mxcTestFile(t, home, "tools", mxcExecutable)
	link := func(target string, parts ...string) string {
		dir := filepath.Join(parts...)
		mxcTestLink(t, dir, target)
		return filepath.Join(dir, mxcExecutable)
	}
	linkInProject := link(filepath.Dir(installed), project, "link")

	tests := []struct {
		name, path string
		wantErr    bool
	}{
		{name: "its own directory", path: installed},
		{name: "a link to its own directory", path: link(filepath.Dir(installed), home, "current")},
		{name: "the project", path: inProject, wantErr: true},
		{name: "the temporary directory", path: mxcTestFile(t, os.TempDir(), "mxc", mxcExecutable), wantErr: true},
		{name: "the npm cache", path: mxcTestFile(t, home, "AppData", "Local", "npm-cache", mxcExecutable), wantErr: true},
		{name: "the pip cache", path: mxcTestFile(t, home, "AppData", "Local", "pip", "Cache", mxcExecutable), wantErr: true},
		{name: "a writable directory of the policy", path: inTools, wantErr: true},
		{name: "a link to the project", path: link(filepath.Dir(inProject), home, "to-project"), wantErr: true},
		{name: "a link in the project", path: linkInProject, wantErr: true},
		{name: "a link to a link in the project", path: link(filepath.Dir(linkInProject), home, "to-link"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sb, started := mxcTestSandbox(t, tt.path)
			err := sb.check([]string{filepath.Dir(inTools)})
			if tt.wantErr {
				require.ErrorContains(t, err, "a command can write to")
				assert.Empty(t, *started)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{installed}, *started)
			assert.Equal(t, installed, sb.binary)
		})
	}

	t.Run("a run with a policy that can write to it", func(t *testing.T) {
		policy := mxcTestProfile(t, "npm")
		policy.Filesystem.AllowWrite = append(policy.Filesystem.AllowWrite, "${HOME}/tools/**")
		cmd := exec.Command(`C:\Windows\System32\cmd.exe`, "/c", "exit")
		cmd.Env = os.Environ()
		sb, started := mxcTestSandbox(t, inTools)
		_, err := sb.Execute(context.Background(), cmd, policy, nil)
		require.ErrorContains(t, err, "a command can write to")
		assert.Empty(t, *started)
		assert.Equal(t, `C:\Windows\System32\cmd.exe`, cmd.Path)
	})
}

func TestCheckMXCProbe(t *testing.T) {
	assert.NoError(t, checkMXCProbe([]byte(`{"tier":"base-container"}`)))
	for _, out := range []string{`{"tier":"appcontainer-dacl"}`, `{}`, `not json`, ``} {
		assert.Error(t, checkMXCProbe([]byte(out)), out)
	}
}

func TestMXCRulesForBuiltinProfiles(t *testing.T) {
	tests := []struct {
		profile string
		wantErr string
	}{
		{profile: "npm"},
		{profile: "npx"},
		{profile: "pip"},
		{profile: "exec"},
		{profile: "pnpm", wantErr: "_tmp_*"},
	}
	for _, tt := range tests {
		t.Run(tt.profile, func(t *testing.T) {
			project, home := mxcTestProject(t)
			rules, err := mxcTestRules(t, mxcTestProfile(t, tt.profile), project)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			assert.Equal(t, mxcWrite, rules.access(filepath.Join(project, "package.json")))
			assert.Equal(t, mxcNone, rules.access(filepath.Join(project, ".git", "hooks")))
			assert.NotEqual(t, mxcWrite, rules.access(filepath.Join(project, ".vscode", "tasks.json")))
			assert.Equal(t, mxcNone, rules.access(filepath.Join(home, "other", "file.txt")))
			assert.Equal(t, mxcNone, rules.access(filepath.Join(home, ".ssh", "id")))
		})
	}
}

func TestMXCRulesGrantTheDefaultCacheDirectories(t *testing.T) {
	project, home := mxcTestProject(t)
	local := filepath.Join(home, "AppData", "Local")

	npm, err := mxcTestRules(t, mxcTestProfile(t, "npm"), project)
	require.NoError(t, err)
	pip, err := mxcTestRules(t, mxcTestProfile(t, "pip"), project)
	require.NoError(t, err)

	assert.Equal(t, mxcWrite, npm.access(filepath.Join(local, "npm-cache")))
	assert.Equal(t, mxcNone, npm.access(filepath.Join(local, "pip", "Cache")))
	assert.Equal(t, mxcWrite, pip.access(filepath.Join(local, "pip", "Cache")))
	assert.Equal(t, mxcNone, pip.access(filepath.Join(local, "npm-cache")))
}

func TestMXCRulesDenyExistingCredentialFilesAtAnyDepth(t *testing.T) {
	project, home := mxcTestProject(t)
	inProject := mxcTestFile(t, project, "a", "b", "c", "d", "e", ".env.local")
	inCache := mxcTestFile(t, home, "AppData", "Local", "npm-cache", "x", ".env")
	config := mxcTestFile(t, project, "packages", ".aws", "config")

	rules, err := mxcTestRules(t, mxcTestProfile(t, "npm"), project)
	require.NoError(t, err)
	filesystem, pinned := rules.filesystem()

	for _, path := range []string{inProject, inCache, filepath.Dir(config)} {
		assert.Contains(t, filesystem.Denied, path)
		assert.Contains(t, pinned, filepath.Dir(path), "the folder of a protected file keeps its name")
	}
	assert.Equal(t, mxcNone, rules.access(config))
	assert.Contains(t, filesystem.Denied, filepath.Join(project, ".env"), "a missing file at a known path stays protected")
}

func TestMXCRulesHonorAnExactOverride(t *testing.T) {
	project, _ := mxcTestProject(t)
	allowed := mxcTestFile(t, project, ".env.test")
	other := mxcTestFile(t, project, ".env.prod")
	policy := mxcTestProfile(t, "npm")
	policy.Filesystem.AllowRead = append(policy.Filesystem.AllowRead, allowed)

	rules, err := mxcTestRules(t, policy, project)
	require.NoError(t, err)
	assert.Equal(t, mxcRead, rules.access(allowed))
	assert.Equal(t, mxcNone, rules.access(other))
}

func TestMXCRulesRefuseALinkInAWritableDirectory(t *testing.T) {
	project, home := mxcTestProject(t)
	other := filepath.Dir(mxcTestFile(t, home, "work", "other", "notes.txt"))
	mxcTestLink(t, filepath.Join(project, "cache"), other)
	mxcTestLink(t, filepath.Join(home, "to-cache"), filepath.Join(project, "cache"))
	mxcTestLink(t, filepath.Join(home, "store"), other)
	require.NoError(t, os.MkdirAll(filepath.Join(project, "real"), 0o755))
	mxcTestLink(t, filepath.Join(project, "inside"), filepath.Join(project, "real"))

	tests := []struct {
		name        string
		read, write []string
		noRoot      bool
		wantErr     bool
	}{
		{name: "the link first", write: []string{"${CWD}/cache/**", "${CWD}/**"}, wantErr: true},
		{name: "the link last", write: []string{"${CWD}/**", "${CWD}/cache/**"}, wantErr: true},
		{name: "a read rule", read: []string{"${CWD}/cache/**"}, write: []string{"${CWD}/**"}, wantErr: true},
		{name: "a link to the link", write: []string{"${HOME}/to-cache/**", "${CWD}/**"}, wantErr: true},
		{name: "a read rule to a directory that is only writable", read: []string{"${CWD}/cache/**"}, write: []string{"${CWD}/**", "${HOME}/work/other/**"}, noRoot: true, wantErr: true},
		{name: "a read rule to a directory that is readable and writable", read: []string{"${CWD}/cache/**"}, write: []string{"${CWD}/**", "${HOME}/work/other/**"}},
		{name: "a read rule to a directory that another rule names", read: []string{"${CWD}/cache/**", "${HOME}/work/other/**"}, write: []string{"${CWD}/**"}, noRoot: true},
		{name: "a link that stays in the project", write: []string{"${CWD}/inside/**", "${CWD}/**"}},
		{name: "a link that no command can change", write: []string{"${HOME}/store/**", "${CWD}/**"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := &sandbox.SandboxPolicy{Name: "test"}
			policy.Filesystem.AllowRead = tt.read
			if !tt.noRoot {
				policy.Filesystem.AllowRead = append([]string{"/"}, tt.read...)
			}
			policy.Filesystem.AllowWrite = tt.write
			_, err := mxcTestRules(t, policy, project)
			if tt.wantErr {
				require.ErrorContains(t, err, "goes through a link")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestMXCRulesTrustOnlyKnownPythonInstalls(t *testing.T) {
	project, home := mxcTestProject(t)
	pip := mxcTestFile(t, project, ".venv", "Scripts", "pip.exe")
	installed := filepath.Dir(mxcTestFile(t, home, "AppData", "Roaming", "uv", "python", "cpython-3.13.1", "python.exe"))
	linked := filepath.Join(filepath.Dir(installed), "cpython-3.13")
	mxcTestLink(t, linked, installed)
	other := filepath.Dir(mxcTestFile(t, home, "work", "other", "python.exe"))

	rules := func(python string, read ...string) (*mxcRules, error) {
		require.NoError(t, os.WriteFile(filepath.Join(project, ".venv", "pyvenv.cfg"), []byte("home = "+python+"\r\n"), 0o600))
		policy := mxcTestProfile(t, "pip")
		policy.Filesystem.AllowRead = append(policy.Filesystem.AllowRead, read...)
		return newMXCRules(policy, mxcHost{cwd: project, tmpDir: canonicalPath(t.TempDir()), program: pip, env: os.Environ()})
	}

	for _, python := range []string{installed, linked} {
		r, err := rules(python)
		require.NoError(t, err)
		assert.Equal(t, mxcRead, r.access(filepath.Join(installed, "python.exe")))
		filesystem, _ := r.filesystem()
		assert.Contains(t, filesystem.ReadOnly, filepath.Dir(linked), "MXC lists a link only when its parent is readable")
	}
	for _, python := range []string{other, installed + `\..\..\..\..\..\work\other`} {
		_, err := rules(python)
		require.ErrorContains(t, err, "a package can change that file")
	}

	r, err := rules(other, other)
	require.NoError(t, err)
	assert.Equal(t, mxcRead, r.access(filepath.Join(other, "python.exe")))
}

func TestMXCRulesKeepAnAuthoredDenyOverAnExactAllow(t *testing.T) {
	project, home := mxcTestProject(t)
	file := mxcTestFile(t, project, ".env.test")
	link := filepath.Join(home, "link")
	mxcTestLink(t, link, project)
	access := func(change func(*sandbox.SandboxPolicy)) mxcAccess {
		policy := &sandbox.SandboxPolicy{Name: "test"}
		policy.Filesystem.AllowRead = []string{"/", file}
		policy.Filesystem.AllowWrite = []string{"${CWD}/**", file}
		change(policy)
		rules, err := mxcTestRules(t, policy, project)
		require.NoError(t, err)
		return rules.access(file)
	}

	assert.Equal(t, mxcWrite, access(func(*sandbox.SandboxPolicy) {}), "an exact allow lifts the mandatory pattern")
	assert.Equal(t, mxcRead, access(func(p *sandbox.SandboxPolicy) {
		p.Filesystem.DenyWrite = []string{"**/.env.*"}
	}))
	for _, dir := range []string{project, link} {
		t.Chdir(dir)
		project = dir
		assert.Equal(t, mxcNone, access(func(p *sandbox.SandboxPolicy) {
			p.Filesystem.DenyRead = []string{"${CWD}/.env.*"}
		}), dir)
	}
}

func TestMXCRulesSearchAProjectBehindALink(t *testing.T) {
	project, home := mxcTestProject(t)
	file := mxcTestFile(t, project, "packages", "a", ".env.local")
	link := filepath.Join(home, "link")
	mxcTestLink(t, link, project)
	t.Chdir(link)

	rules, err := mxcTestRules(t, mxcTestProfile(t, "npm"), link)
	require.NoError(t, err)
	filesystem, _ := rules.filesystem()
	assert.Contains(t, filesystem.ReadWrite, project)
	assert.Contains(t, filesystem.Denied, file)
}

func TestMXCRulesRefuseWhatMXCCannotEnforce(t *testing.T) {
	tests := []struct {
		name    string
		change  func(*sandbox.SandboxPolicy)
		wantErr string
	}{
		{"deny_read pattern in the project", func(p *sandbox.SandboxPolicy) {
			p.Filesystem.DenyRead = []string{"${CWD}/**/*.pem"}
		}, "is a pattern"},
		{"deny_write pattern at any depth", func(p *sandbox.SandboxPolicy) {
			p.Filesystem.DenyWrite = []string{"**/*.lock"}
		}, "is a pattern"},
		{"deny_exec pattern in a readable directory", func(p *sandbox.SandboxPolicy) {
			p.Process.DenyExec = []string{`C:\Windows\System32\cu*.exe`}
		}, "is a pattern"},
		{"allow_write pattern", func(p *sandbox.SandboxPolicy) {
			p.Filesystem.AllowWrite = []string{"${HOME}/tool-*/**"}
		}, "is a pattern"},
		{"allow_write of every path", func(p *sandbox.SandboxPolicy) {
			p.Filesystem.AllowWrite = []string{"/**"}
		}, "writes to every path"},
		{"deny_read of every path", func(p *sandbox.SandboxPolicy) {
			p.Filesystem.DenyRead = []string{"/"}
		}, "denies every path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			project, _ := mxcTestProject(t)
			policy := &sandbox.SandboxPolicy{Name: "test"}
			policy.Filesystem.AllowRead = []string{"/"}
			policy.Filesystem.AllowWrite = []string{"${CWD}/**"}
			tt.change(policy)
			_, err := mxcTestRules(t, policy, project)
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestMXCRulesRefuseAnUnfinishedSearch(t *testing.T) {
	project, _ := mxcTestProject(t)
	mxcTestFile(t, project, "a.txt")
	mxcTestFile(t, project, "b.txt")
	previous := mxcMaxScanEntries
	t.Cleanup(func() { mxcMaxScanEntries = previous })
	mxcMaxScanEntries = 2

	_, err := mxcTestRules(t, mxcTestProfile(t, "npm"), project)
	require.ErrorContains(t, err, "cannot search")
}

func TestMXCNetworkRules(t *testing.T) {
	rt := &sandbox.ExecutionContext{ProxyAddr: "127.0.0.1:4321"}
	off := mxcNetwork{Egress: mxcEgress{"deny"}, Ingress: mxcIngress{"deny", "deny"}}

	network, runtimeConfig, err := mxcNetworkRules(&sandbox.SandboxPolicy{}, rt)
	require.NoError(t, err)
	assert.Equal(t, off, network)
	assert.Nil(t, runtimeConfig)

	open := &sandbox.SandboxPolicy{Network: sandbox.NetworkPolicy{AllowOutbound: []string{"example.com:443"}}}
	network, runtimeConfig, err = mxcNetworkRules(open, rt)
	require.NoError(t, err)
	assert.Equal(t, "allow", network.Egress.Default)
	assert.Nil(t, runtimeConfig)

	open.NetworkViaProxyOnly = utils.PtrTo(true)
	_, _, err = mxcNetworkRules(open, rt)
	require.ErrorContains(t, err, "can connect to a port that the command opens")

	open.AllowNetworkBind = utils.PtrTo(true)
	network, runtimeConfig, err = mxcNetworkRules(open, rt)
	require.NoError(t, err)
	assert.Equal(t, "deny", network.Egress.Default)
	assert.Equal(t, "http://127.0.0.1:4321", runtimeConfig.NetworkProxy)

	_, _, err = mxcNetworkRules(open, &sandbox.ExecutionContext{})
	require.Error(t, err)
}

func TestMXCEnvKeepsOneNamePerVariable(t *testing.T) {
	env := mxcEnv([]string{"Path=a", "PATH=b", "=C:=C:\\", "temp=old", mxcConfigEnv + "=x"}, `C:\tmp`)
	assert.ElementsMatch(t, []string{"PATH=b", `TEMP=C:\tmp`, `TMP=C:\tmp`, `TMPDIR=C:\tmp`}, env)
}

func TestMXCRefusesARequestThatIsTooLarge(t *testing.T) {
	_, home := mxcTestProject(t)
	sb, _ := mxcTestSandbox(t, mxcTestFile(t, home, "mxc", mxcExecutable))
	cmd := exec.Command(`C:\Windows\System32\cmd.exe`, "/c", "exit")
	cmd.Env = append(os.Environ(), "LARGE="+strings.Repeat("x", mxcMaxConfigLen))
	_, err := sb.Execute(context.Background(), cmd, mxcTestProfile(t, "npm"), nil)
	require.ErrorContains(t, err, "the limit is")
	assert.Equal(t, `C:\Windows\System32\cmd.exe`, cmd.Path)
}

func TestBatchCommandLineKeepsArguments(t *testing.T) {
	testBinary, err := os.Executable()
	require.NoError(t, err)
	dir := t.TempDir()
	batch := filepath.Join(dir, "manager 100%.cmd")
	require.NoError(t, os.WriteFile(batch, []byte("@\""+testBinary+"\" %*\r\n"), 0o600))

	want := []string{
		"install", "lodash@^4.17.0", "a b", "", "a&echo injected", "a|b", "<in>", "%USERNAME%", "%%", "!USERNAME!",
		`C:\dir\`, `C:\a dir\`, "(x)", "a=b,c;d", "^",
	}
	line, err := batchCommandLine(batch, want)
	require.NoError(t, err)

	argsFile := filepath.Join(dir, "args.json")
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: line}
	cmd.Env = append(os.Environ(), mxcTestArgsEnv+"="+argsFile)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Empty(t, string(out))

	data, err := os.ReadFile(argsFile)
	require.NoError(t, err)
	var got []string
	require.NoError(t, json.Unmarshal(data, &got))
	assert.Equal(t, want, got)
}

func TestBatchCommandLineRefusesWhatItCannotQuote(t *testing.T) {
	for _, arg := range []string{`a"b`, "a\nb", "a\rb", "a\x00b"} {
		_, err := batchCommandLine(`C:\npm.cmd`, []string{arg})
		assert.Error(t, err, "%q", arg)
	}
}

// The tests below run commands in a real MXC sandbox. They skip where MXC is
// not installed or Windows is too old for it. A broken MXC fails them.

func runInMXC(t *testing.T, policy *sandbox.SandboxPolicy, rt *sandbox.ExecutionContext, script string) (string, error) {
	t.Helper()
	if os.Getenv(mxcBinDirEnv) == "" {
		t.Skipf("%s is not set", mxcBinDirEnv)
	}
	sb, err := newMXCSandbox()
	require.NoError(t, err)
	if err := sb.Check(); err != nil {
		if strings.Contains(err.Error(), "isolation tier") {
			t.Skipf("MXC is not available: %v", err)
		}
		require.NoError(t, err)
	}

	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + cmd.Path + `" /d /s /v:off /c "` + script + `"`}
	cmd.Env = os.Environ()
	result, err := sb.Execute(context.Background(), cmd, policy, rt)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, result.Close()) })

	out, err := cmd.CombinedOutput()
	return string(out), err
}

func requireDummy(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.True(t, string(data) == mxcTestDummy, "%s changed", path)
}

func TestMXCAllowsWorkInTheProject(t *testing.T) {
	project, _ := mxcTestProject(t)
	out, err := runInMXC(t, mxcTestProfile(t, "npm"), nil, `mkdir sub& echo ok> sub\file.txt& type sub\file.txt& echo x> %TEMP%\t.txt& exit 7`)
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr, out)
	assert.Equal(t, 7, exitErr.ExitCode())
	assert.Contains(t, out, "ok")
	assert.FileExists(t, filepath.Join(project, "sub", "file.txt"))
}

func TestMXCRefusesAWriteOutsideTheProject(t *testing.T) {
	_, home := mxcTestProject(t)
	existing := mxcTestFile(t, home, "outside.txt")
	created := filepath.Join(home, "created.txt")

	out, err := runInMXC(t, mxcTestProfile(t, "npm"), nil, `echo x> "`+created+`"& echo x> "`+existing+`"& del "`+existing+`"`)
	assert.Contains(t, out, "Access is denied.", "%v", err)
	assert.NoFileExists(t, created)
	requireDummy(t, existing)
}

func TestMXCProtectsCredentialFiles(t *testing.T) {
	project, home := mxcTestProject(t)
	files := []string{
		mxcTestFile(t, project, ".env"),
		mxcTestFile(t, project, "packages", "app", ".env.local"),
		mxcTestFile(t, home, ".ssh", "dummy"),
	}
	for _, path := range files {
		out, _ := runInMXC(t, mxcTestProfile(t, "npm"), nil, `type "`+path+`"& echo x> "`+path+`"& del /f "`+path+`"`)
		assert.False(t, strings.Contains(out, mxcTestDummy), "%s is readable", path)
		requireDummy(t, path)
	}
}

func TestMXCKeepsGitHooksAndMissingProtectedFilesOut(t *testing.T) {
	project, _ := mxcTestProject(t)
	require.NoError(t, os.MkdirAll(filepath.Join(project, ".git"), 0o755))

	_, _ = runInMXC(t, mxcTestProfile(t, "npm"), nil, `echo x> .env& mkdir .git\hooks& echo x> .git\hooks\pre-commit& mkdir .github\workflows& mkdir .vscode`)
	for _, name := range []string{".env", `.git\hooks`, `.github\workflows`, ".vscode"} {
		assert.NoFileExists(t, filepath.Join(project, name))
		assert.NoDirExists(t, filepath.Join(project, name))
	}
}

func TestMXCProtectsAFileWhenItsFolderIsRenamed(t *testing.T) {
	project, _ := mxcTestProject(t)
	path := mxcTestFile(t, project, "packages", "app", ".env")

	out, _ := runInMXC(t, mxcTestProfile(t, "npm"), nil, `ren packages\app moved& ren packages moved& type packages\moved\.env moved\app\.env`)
	assert.False(t, strings.Contains(out, mxcTestDummy))
	requireDummy(t, path)
}

func TestMXCEnforcesDenyExec(t *testing.T) {
	mxcTestProject(t)
	policy := mxcTestProfile(t, "npm")
	policy.Process.DenyExec = append(policy.Process.DenyExec, `C:\Windows\System32\whoami.exe`)
	out, err := runInMXC(t, policy, nil, `C:\Windows\System32\whoami.exe`)
	require.Error(t, err)
	assert.Contains(t, out, "Access is denied.")
}

func TestMXCNetwork(t *testing.T) {
	serve := func(addr, body string) string {
		listener, err := net.Listen("tcp", addr)
		require.NoError(t, err)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, err := w.Write([]byte(body))
			assert.NoError(t, err)
		}))
		require.NoError(t, server.Listener.Close())
		server.Listener = listener
		server.Start()
		t.Cleanup(server.Close)
		return listener.Addr().String()
	}
	proxy := serve("127.0.0.1:0", "proxy-reached")
	others := []string{serve("127.0.0.1:0", "other-reached"), serve("[::1]:0", "other-reached")}
	script := func(addr string) string {
		return `C:\Windows\System32\curl.exe -s -m 5 --noproxy * http://` + addr + `/`
	}
	base := func() *sandbox.SandboxPolicy {
		policy := &sandbox.SandboxPolicy{Name: "test"}
		policy.Filesystem.AllowRead = []string{"/"}
		policy.Filesystem.AllowWrite = []string{"${CWD}/**"}
		return policy
	}
	rt := &sandbox.ExecutionContext{ProxyAddr: proxy}
	mxcTestProject(t)

	t.Run("off without allow_outbound", func(t *testing.T) {
		out, err := runInMXC(t, base(), rt, script(proxy))
		assert.Error(t, err)
		assert.NotContains(t, out, "reached")
	})
	t.Run("on with allow_outbound", func(t *testing.T) {
		policy := base()
		policy.Network.AllowOutbound = []string{"*:*"}
		out, err := runInMXC(t, policy, rt, script(proxy))
		assert.NoError(t, err)
		assert.Contains(t, out, "proxy-reached")
	})
	t.Run("only the proxy with network_via_proxy_only", func(t *testing.T) {
		policy := base()
		policy.Network.AllowOutbound = []string{"*:*"}
		policy.NetworkViaProxyOnly = utils.PtrTo(true)
		policy.AllowNetworkBind = utils.PtrTo(true)
		out, err := runInMXC(t, policy, rt, script(proxy))
		assert.NoError(t, err)
		assert.Contains(t, out, "proxy-reached")

		for _, other := range others {
			out, err = runInMXC(t, policy, rt, script(other))
			assert.Error(t, err)
			assert.NotContains(t, out, "reached")
		}
	})
}

func TestMXCRequestStaysOffTheCommandLine(t *testing.T) {
	project, home := mxcTestProject(t)
	binary := mxcTestFile(t, home, "mxc", mxcExecutable)
	cmd := exec.Command(`C:\tools\npm.cmd`, "install", "a&b")
	cmd.Env = append(os.Environ(), "DUMMY_NAME="+mxcTestDummy)
	sb, _ := mxcTestSandbox(t, binary)
	result, err := sb.Execute(context.Background(), cmd, mxcTestProfile(t, "exec"), &sandbox.ExecutionContext{ProxyAddr: "127.0.0.1:4321"})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, result.Close()) })

	assert.Equal(t, []string{binary, "--config-env"}, cmd.Args)
	assert.Equal(t, filepath.Dir(binary), cmd.Dir, "wxc-exec does not start in the project")
	encoded := envValue(cmd.Env, mxcConfigEnv)
	data, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	var request mxcRequest
	require.NoError(t, json.Unmarshal(data, &request))
	assert.True(t, strings.HasSuffix(request.Process.CommandLine, `/c ""C:\tools\npm.cmd" install "a&b""`), request.Process.CommandLine)
	assert.Contains(t, request.Process.Env, "DUMMY_NAME="+mxcTestDummy)
	assert.Equal(t, project, request.Process.Cwd)
	assert.False(t, request.UI.Injection)
}
