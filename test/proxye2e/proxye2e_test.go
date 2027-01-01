package proxye2e

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/flows"
	"github.com/safedep/pmg/internal/runner"
	"github.com/safedep/pmg/packagemanager"
	"github.com/safedep/pmg/proxy"
	"github.com/safedep/pmg/proxy/interceptors"
	"github.com/safedep/pmg/sandbox/executor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func recent() time.Time { return time.Now().Add(-24 * time.Hour) }
func old() time.Time    { return time.Now().Add(-100 * 24 * time.Hour) }

func cooldownEnabled(days int) func(rc *config.RuntimeConfig) {
	return func(rc *config.RuntimeConfig) {
		rc.Config.DependencyCooldown = config.DependencyCooldownConfig{Enabled: true, Days: days}
	}
}

// combineConfig runs each mutator in order, letting a case compose a custom
// registry definition with an unrelated setting such as cooldown.
func combineConfig(fns ...func(rc *config.RuntimeConfig)) func(rc *config.RuntimeConfig) {
	return func(rc *config.RuntimeConfig) {
		for _, fn := range fns {
			if fn != nil {
				fn(rc)
			}
		}
	}
}

// customRegistry appends one proxy.registries entry. Combine several with
// combineConfig to model multiple registries sharing a host.
func customRegistry(name string, ecosystem config.ProxyRegistryEcosystem, endpointURLs ...string) func(rc *config.RuntimeConfig) {
	endpoints := make([]config.ProxyRegistryEndpointConfig, len(endpointURLs))
	for i, u := range endpointURLs {
		endpoints[i] = config.ProxyRegistryEndpointConfig{URL: u}
	}
	return func(rc *config.RuntimeConfig) {
		rc.Config.Proxy.Registries = append(rc.Config.Proxy.Registries, config.ProxyRegistryConfig{
			Name:      name,
			Ecosystem: ecosystem,
			Endpoints: endpoints,
		})
	}
}

func TestProxyFlow_Npm(t *testing.T) {
	RunCases(t, []TestCase{
		{
			Name: "clean package is analyzed and allowed",
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("left-pad", "1.0.0"))
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "1.0.0"))
				assert.GreaterOrEqual(t, h.Stats().AllowedCount, 1)
			},
		},
		{
			Name: "verified malware is blocked before download",
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "evil", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("evil", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.False(t, h.Registry.DownloadedTarball("evil", "1.0.0"))
				assert.Len(t, h.BlockedPackages(), 1)
			},
		},
		{
			Name: "suspicious package blocked when user declines",
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "maybe", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("maybe", "1.0.0", Suspicious())
				h.Confirm.AutoDeny()
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("maybe", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Len(t, h.Confirm.Prompts(), 1)
				assert.False(t, h.Registry.DownloadedTarball("maybe", "1.0.0"))
			},
		},
		{
			Name: "suspicious package allowed when user confirms",
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "maybe", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("maybe", "1.0.0", Suspicious())
				h.Confirm.AutoApprove()
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("maybe", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Len(t, h.Confirm.Prompts(), 1)
				assert.True(t, h.Registry.DownloadedTarball("maybe", "1.0.0"))
				assert.GreaterOrEqual(t, h.Stats().ConfirmedCount, 1)
			},
		},
		{
			Name: "suspicious package blocked in a terminal when the sandbox has no PTY",
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "maybe", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("maybe", "1.0.0", Suspicious())
				h.Confirm.AutoApprove()
			},
			Exec: func(h *Harness) ExecResult {
				exe, err := os.Executable()
				require.NoError(h.t, err)
				require.NoError(h.t, runner.ExecuteWithOptions(context.Background(), &packagemanager.ParsedCommand{
					Command: packagemanager.Command{Exe: exe, Args: []string{"-test.list=^$"}},
				}, runner.ExecuteOptions{
					Mode:            runner.ExecutionModeAuto,
					IsInteractive:   func() bool { return true },
					Sandbox:         &executor.Resolution{NoPTY: true},
					BeforeDirectRun: flows.RejectSuspicious(h.confChan, h.interaction),
				}))
				return h.Npm().Install("maybe", "1.0.0")
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Empty(t, h.Confirm.Prompts())
				assert.False(t, h.Registry.DownloadedTarball("maybe", "1.0.0"))
			},
		},
		{
			Name:   "paranoid mode blocks suspicious without prompting",
			Config: func(rc *config.RuntimeConfig) { rc.Config.Paranoid = true },
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "maybe", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("maybe", "1.0.0", Suspicious())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("maybe", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Empty(t, h.Confirm.Prompts())
			},
		},
		{
			Name:   "cooldown strips in-window version from metadata",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", Clean())
				h.Analyzer.SetNpm("left-pad", "2.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				meta := h.Npm().FetchMetadata("left-pad")
				assert.False(t, meta.HasVersion("2.0.0"), "in-window version must be stripped")
				assert.True(t, meta.HasVersion("1.0.0"), "out-of-window version must survive")
				assert.False(t, h.Registry.DownloadedTarball("left-pad", "2.0.0"))
			},
		},
		{
			// npm requests scoped packuments with an encoded slash
			// (/@scope%2Fdemo). Registry matching must hand the parser the
			// decoded path, or scoped metadata fails to parse and cooldown is
			// silently skipped.
			Name:   "cooldown strips in-window version from scoped package metadata",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "@scope/demo", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Npm().FetchMetadataFrom(npmRegistryBaseURL, "@scope%2Fdemo").Outcome)
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				meta := npmMetadataFromResult(t, res)
				assert.False(t, meta.HasVersion("2.0.0"), "in-window version must be stripped")
				assert.True(t, meta.HasVersion("1.0.0"), "out-of-window version must survive")
			},
		},
		{
			Name:           "cooldown records a blocked pinned version",
			Config:         cooldownEnabled(7),
			PinnedVersions: map[string]string{"left-pad": "2.0.0"},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.GreaterOrEqual(t, h.Stats().CooldownBlockedCount, 1)
				blocks := h.CooldownBlocks()
				var found bool
				for _, b := range blocks {
					if b.Name == "left-pad" && b.Version == "2.0.0" {
						found = true
					}
				}
				assert.True(t, found, "pinned in-window version should be recorded as a cooldown block")
				assert.Empty(t, h.CooldownWithheld(), "a definite block must not also be recorded as withheld")
			},
		},
		{
			Name:   "cooldown records withheld versions when the resolver falls back",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "1.0.0"), "resolver must fall back to the repaired latest")
				assert.Equal(t, 0, h.Stats().CooldownBlockedCount, "a successful fallback is not a block")

				withheld := h.CooldownWithheld()
				assert.Len(t, withheld, 1)
				assert.Equal(t, "left-pad", withheld[0].Name)
				assert.Len(t, withheld[0].Versions, 1)
				assert.Equal(t, "2.0.0", withheld[0].Versions[0].Version)
				assert.Positive(t, withheld[0].Versions[0].DaysLeft)
			},
		},
		{
			Name:   "cooldown records a withheld hint when an undated version survives",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", NoTime: true},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "1.0.0"))

				meta := h.Npm().FetchMetadata("left-pad")
				assert.False(t, meta.HasVersion("2.0.0"), "the strip removes the in-window version")
				assert.True(t, meta.HasVersion("1.0.0"), "the strip keeps the undated version")
				assert.Empty(t, h.CooldownBlocks(), "the undated version stays installable")

				withheld := h.CooldownWithheld()
				require.Len(t, withheld, 1)
				assert.Equal(t, "left-pad", withheld[0].Name)
				require.Len(t, withheld[0].Versions, 1)
				assert.Equal(t, "2.0.0", withheld[0].Versions[0].Version)
			},
		},
		{
			// Models a transitive exact pin (e.g. posthog-node requiring exactly
			// @posthog/core@1.47.0): the version is not CLI-pinned, eligible
			// versions remain, but resolution still fails. PMG cannot record a
			// block here; the withheld record is what the failure report shows.
			Name:   "cooldown withheld exact transitive pin fails without a block record",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "core", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("core", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, h.Registry.DownloadedTarball("core", "2.0.0"), "stripped version must not resolve")
				assert.Equal(t, 0, h.Stats().CooldownBlockedCount)
				assert.Empty(t, h.CooldownBlocks())

				withheld := h.CooldownWithheld()
				assert.Len(t, withheld, 1)
				assert.Equal(t, "core", withheld[0].Name)
				assert.Len(t, withheld[0].Versions, 1)
				assert.Equal(t, "2.0.0", withheld[0].Versions[0].Version)
			},
		},
		{
			Name:   "cooldown all-in-window block is not duplicated as withheld",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "1.0.1", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: recent()},
					{Version: "1.0.1", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.GreaterOrEqual(t, h.Stats().CooldownBlockedCount, 1, "all versions in window is a definite block")
				assert.Empty(t, h.CooldownWithheld())
				assert.False(t, h.Registry.DownloadedTarball("left-pad", "1.0.0"))
				assert.False(t, h.Registry.DownloadedTarball("left-pad", "1.0.1"))
			},
		},
		{
			// Regression: a pinned version that survives stripping via the skip
			// list must not be reported as a cooldown block. Only the other
			// stripped versions are recorded, as withheld.
			Name: "cooldown skip-listed pinned version installs without a block record",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{
					Enabled: true, Days: 7,
					Skip: []config.TrustedPackage{{Purl: "pkg:npm/left-pad@2.0.0"}},
				}
			},
			PinnedVersions: map[string]string{"left-pad": "2.0.0"},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "2.1.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
					{Version: "2.1.0", PublishedAt: recent()},
				}})
				h.Analyzer.SetNpm("left-pad", "2.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "2.0.0"), "skip-listed pinned version must install")
				assert.Equal(t, 0, h.Stats().CooldownBlockedCount, "surviving pinned version must not be recorded as blocked")
				assert.Empty(t, h.CooldownBlocks())

				withheld := h.CooldownWithheld()
				assert.Len(t, withheld, 1)
				assert.Len(t, withheld[0].Versions, 1)
				assert.Equal(t, "2.1.0", withheld[0].Versions[0].Version)
			},
		},
		{
			Name:   "cooldown allows out-of-window version",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "1.0.0"))
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("left-pad", "1.0.0"))
			},
		},
		{
			Name: "cooldown skip waives wait but malware still blocks",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{
					Enabled: true, Days: 7,
					Skip: []config.TrustedPackage{{Purl: "pkg:npm/left-pad@2.0.0"}},
				}
			},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "2.0.0",
					Versions: []NpmVersion{{Version: "2.0.0", PublishedAt: recent()}}})
				h.Analyzer.SetNpm("left-pad", "2.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				meta := h.Npm().FetchMetadata("left-pad")
				assert.True(t, meta.HasVersion("2.0.0"), "skip-listed version must survive cooldown")
				assert.True(t, res.Blocked(), "malware analysis still applies to a cooldown-skipped version")
				assert.GreaterOrEqual(t, h.Analyzer.AnalyzedCount("left-pad", "2.0.0"), 1)
			},
		},
		{
			Name: "cooldown skip fast-tracks a clean in-window version",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{
					Enabled: true, Days: 7,
					Skip: []config.TrustedPackage{{Purl: "pkg:npm/left-pad@2.0.0"}},
				}
			},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
				h.Analyzer.SetNpm("left-pad", "2.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				meta := h.Npm().FetchMetadata("left-pad")
				assert.True(t, meta.HasVersion("2.0.0"), "skip-listed in-window version must survive cooldown")
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "2.0.0"))
				assert.GreaterOrEqual(t, h.Analyzer.AnalyzedCount("left-pad", "2.0.0"), 1, "skip waives cooldown only, not malware analysis")
			},
		},
		{
			Name: "cooldown whole-package skip keeps every version",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{
					Enabled: true, Days: 7,
					Skip: []config.TrustedPackage{{Purl: "pkg:npm/left-pad"}},
				}
			},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: recent()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
				h.Analyzer.SetNpm("left-pad", "2.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				meta := h.Npm().FetchMetadata("left-pad")
				assert.True(t, meta.HasVersion("1.0.0"), "version-less skip must keep all in-window versions")
				assert.True(t, meta.HasVersion("2.0.0"), "version-less skip must keep all in-window versions")
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "2.0.0"))
			},
		},
		{
			Name: "trusted package skips analysis entirely",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.TrustedPackages = []config.TrustedPackage{{Purl: "pkg:npm/left-pad"}}
			},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Equal(t, 0, h.Analyzer.AnalyzedCount("left-pad", "1.0.0"))
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "1.0.0"))
			},
		},
		{
			Name: "trusted package waives both cooldown and malware analysis",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.TrustedPackages = []config.TrustedPackage{{Purl: "pkg:npm/left-pad"}}
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{Enabled: true, Days: 7}
			},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: recent()}}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("left-pad", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				meta := h.Npm().FetchMetadata("left-pad")
				assert.True(t, meta.HasVersion("1.0.0"), "trusted package must bypass an active cooldown window")
				assert.Equal(t, 0, h.Analyzer.AnalyzedCount("left-pad", "1.0.0"), "trusted package must bypass malware analysis")
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "1.0.0"))
			},
		},
		{
			Name:   "insecure mode bypasses analysis",
			Config: func(rc *config.RuntimeConfig) { rc.InsecureInstallation = true },
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "evil", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("evil", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Equal(t, 0, h.Analyzer.AnalyzedCount("evil", "1.0.0"))
			},
		},
		{
			Name: "analyzer NotFound allows the package",
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "unknown", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("unknown", "1.0.0", NotFound())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("unknown", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedTarball("unknown", "1.0.0"))
			},
		},
		{
			Name: "analyzer error fails open and allows",
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "flaky", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("flaky", "1.0.0", ServerError())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("flaky", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedTarball("flaky", "1.0.0"))
				assert.Empty(t, h.Blocks())
				assertUnanalyzed(t, h, packagev1.Ecosystem_ECOSYSTEM_NPM, "flaky", "1.0.0")
			},
		},
	})
}

func TestProxyFlow_AnalyzerErrorFailsOpenInEveryEcosystem(t *testing.T) {
	RunCases(t, []TestCase{
		{
			Name: "pypi analyzer error fails open and reports the package",
			Setup: func(h *Harness) {
				h.Registry.AddPypi(PypiPackage{Name: "flaky", Versions: []PypiVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetPypi("flaky", "1.0.0", ServerError())
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().Install("flaky", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assertUnanalyzed(t, h, packagev1.Ecosystem_ECOSYSTEM_PYPI, "flaky", "1.0.0")
			},
		},
		{
			Name: "go analyzer error fails open and reports the module",
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/flaky",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/flaky", "v1.0.0", ServerError())
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("example.com/flaky", "v1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedGoZip("example.com/flaky", "v1.0.0"))
				assertUnanalyzed(t, h, packagev1.Ecosystem_ECOSYSTEM_GO, "example.com/flaky", "v1.0.0")
			},
		},
		{
			Name: "cargo analyzer error fails open and reports the crate",
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "flaky", Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetCargo("flaky", "1.0.0", ServerError())
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("flaky", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedCrate("flaky", "1.0.0"))
				assertUnanalyzed(t, h, packagev1.Ecosystem_ECOSYSTEM_CARGO, "flaky", "1.0.0")
			},
		},
	})
}

func paranoid(rc *config.RuntimeConfig) { rc.Config.Paranoid = true }

func TestProxyFlow_AnalyzerBreaker(t *testing.T) {
	const version = "1.0.0"
	for _, tc := range []struct {
		name            string
		config          func(*config.RuntimeConfig)
		code            codes.Code
		wantErrorStatus int
		wantNextStatus  int
		wantNextCalls   int
	}{
		{"default after rejection", nil, codes.InvalidArgument, http.StatusOK, http.StatusForbidden, 1},
		{"paranoid after rejection", paranoid, codes.InvalidArgument, http.StatusServiceUnavailable, http.StatusForbidden, 1},
		{"default after timeout", nil, codes.DeadlineExceeded, http.StatusOK, http.StatusOK, 0},
		{"paranoid after timeout", paranoid, codes.DeadlineExceeded, http.StatusServiceUnavailable, http.StatusServiceUnavailable, 0},
	} {
		RunCases(t, []TestCase{{
			Name:   tc.name,
			Config: tc.config,
			Setup: func(h *Harness) {
				for _, name := range []string{"first", "next"} {
					h.Registry.AddNpm(NpmPackage{Name: name, Versions: []NpmVersion{{Version: version, PublishedAt: old()}}})
				}
				h.Analyzer.SetNpm("first", version, Verdict{err: status.Error(tc.code, "query failed")})
				h.Analyzer.SetNpm("next", version, VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				for range 3 {
					res.add(h.Npm().Download("first", version))
				}
				res.add(h.Npm().Download("next", version))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.Len(t, res.Requests, 4)
				for _, r := range res.Requests[:3] {
					require.NoError(t, r.Err)
					assert.Equal(t, tc.wantErrorStatus, r.StatusCode)
				}
				require.NoError(t, res.Requests[3].Err)
				assert.Equal(t, tc.wantNextStatus, res.Requests[3].StatusCode)
				assert.Equal(t, 3, h.Analyzer.AnalyzedCount("first", version))
				assert.Equal(t, tc.wantNextCalls, h.Analyzer.AnalyzedCount("next", version))
			},
		}})
	}
}

func TestProxyFlow_ParanoidBlocksWithoutAVerdict(t *testing.T) {
	ecosystems := []struct {
		name      string
		ecosystem packagev1.Ecosystem
		pkg       string
		version   string
		setup     func(h *Harness, v Verdict)
		install   func(h *Harness) ExecResult
	}{
		{
			name: "npm", ecosystem: packagev1.Ecosystem_ECOSYSTEM_NPM, pkg: "flaky", version: "1.0.0",
			setup: func(h *Harness, v Verdict) {
				h.Registry.AddNpm(NpmPackage{Name: "flaky", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("flaky", "1.0.0", v)
			},
			install: func(h *Harness) ExecResult { return h.Npm().Install("flaky", "1.0.0") },
		},
		{
			name: "pypi", ecosystem: packagev1.Ecosystem_ECOSYSTEM_PYPI, pkg: "flaky", version: "1.0.0",
			setup: func(h *Harness, v Verdict) {
				h.Registry.AddPypi(PypiPackage{Name: "flaky", Versions: []PypiVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetPypi("flaky", "1.0.0", v)
			},
			install: func(h *Harness) ExecResult { return h.Pypi().Install("flaky", "1.0.0") },
		},
		{
			name: "go", ecosystem: packagev1.Ecosystem_ECOSYSTEM_GO, pkg: "example.com/flaky", version: "v1.0.0",
			setup: func(h *Harness, v Verdict) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/flaky",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/flaky", "v1.0.0", v)
			},
			install: func(h *Harness) ExecResult { return h.Go().Install("example.com/flaky", "v1.0.0") },
		},
		{
			name: "cargo", ecosystem: packagev1.Ecosystem_ECOSYSTEM_CARGO, pkg: "flaky", version: "1.0.0",
			setup: func(h *Harness, v Verdict) {
				h.Registry.AddCargo(CargoCrate{Name: "flaky", Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetCargo("flaky", "1.0.0", v)
			},
			install: func(h *Harness) ExecResult { return h.Cargo().Install("flaky", "1.0.0") },
		},
	}

	var cases []TestCase
	for _, eco := range ecosystems {
		cases = append(cases,
			TestCase{
				Name:   eco.name + " analyzer error blocks with 503",
				Config: paranoid,
				Setup:  func(h *Harness) { eco.setup(h, ServerError()) },
				Exec:   eco.install,
				Assert: func(t *testing.T, h *Harness, res ExecResult) {
					assertNoVerdictBlock(t, h, lastRequest(t, res), eco.ecosystem, eco.pkg, eco.version)
					assertUnanalyzed(t, h, eco.ecosystem, eco.pkg, eco.version)
				},
			},
			TestCase{
				Name:   eco.name + " NotFound allows",
				Config: paranoid,
				Setup:  func(h *Harness) { eco.setup(h, NotFound()) },
				Exec:   eco.install,
				Assert: func(t *testing.T, h *Harness, res ExecResult) {
					assert.Equal(t, http.StatusOK, lastRequest(t, res).StatusCode)
					assert.Empty(t, h.Blocks())
					assert.Empty(t, h.Unanalyzed())
				},
			},
		)
	}

	addNpm := func(h *Harness, name string, v Verdict) {
		h.Registry.AddNpm(NpmPackage{Name: name, DistTagLatest: "1.0.0",
			Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
		h.Analyzer.SetNpm(name, "1.0.0", v)
	}
	tripBreaker := func(h *Harness) ExecResult {
		var res ExecResult
		for _, name := range []string{"down-0", "down-1", "down-2"} {
			res.add(h.Npm().Download(name, "1.0.0"))
		}
		return res
	}
	setupTrip := func(h *Harness) {
		for _, name := range []string{"down-0", "down-1", "down-2"} {
			addNpm(h, name, ServerError())
		}
	}
	burst := []string{"burst-0", "burst-1", "burst-2", "burst-3", "burst-4"}

	cases = append(cases,
		TestCase{
			Name: "insecure installation allows without a verdict",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.Paranoid = true
				rc.InsecureInstallation = true
			},
			Setup: func(h *Harness) { addNpm(h, "flaky", ServerError()) },
			Exec:  func(h *Harness) ExecResult { return h.Npm().Install("flaky", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Equal(t, http.StatusOK, lastRequest(t, res).StatusCode)
				assert.Zero(t, h.Analyzer.AnalyzedCount("flaky", "1.0.0"))
				assert.Empty(t, h.Blocks())
			},
		},
		TestCase{
			Name:   "open breaker blocks with no query",
			Config: paranoid,
			Setup: func(h *Harness) {
				setupTrip(h)
				addNpm(h, "left-pad", Clean())
			},
			Exec: func(h *Harness) ExecResult {
				res := tripBreaker(h)
				res.add(h.Npm().Download("left-pad", "1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.Len(t, res.Requests, 4)
				for _, r := range res.Requests {
					assert.Equal(t, http.StatusServiceUnavailable, r.StatusCode)
				}
				assert.Zero(t, h.Analyzer.AnalyzedCount("left-pad", "1.0.0"), "the open breaker answers before the analyzer")
				blocks := h.Blocks()
				require.Len(t, blocks, 4)
				assert.Equal(t, proxy.BlockReasonNoVerdict, blocks[3].Reason)
			},
		},
		TestCase{
			Name:   "a retried download that gets a verdict heals the block",
			Config: paranoid,
			Setup:  func(h *Harness) { addNpm(h, "flaky", ServerError()) },
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.Npm().Download("flaky", "1.0.0"))
				h.Analyzer.SetNpm("flaky", "1.0.0", Clean())
				res.add(h.Npm().Download("flaky", "1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.Len(t, res.Requests, 2)
				assert.Equal(t, http.StatusServiceUnavailable, res.Requests[0].StatusCode)
				assert.Equal(t, http.StatusOK, res.Requests[1].StatusCode)
				assert.Zero(t, h.Stats().BlockedCount, "the install got the package")
				assert.Equal(t, 1, h.Stats().AllowedCount)
			},
		},
		TestCase{
			Name:   "a retry keeps a malware verdict",
			Config: paranoid,
			Setup:  func(h *Harness) { addNpm(h, "evil", FailOnce(VerifiedMalware())) },
			Exec:   func(h *Harness) ExecResult { return h.Npm().Install("evil", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Equal(t, http.StatusForbidden, lastRequest(t, res).StatusCode)
				assert.Equal(t, 2, h.Analyzer.AnalyzedCount("evil", "1.0.0"), "the analyzer retries the transient failure")
				blocks := h.Blocks()
				require.Len(t, blocks, 1)
				assert.Equal(t, proxy.BlockReasonMalware, blocks[0].Reason)
				assert.Empty(t, h.Unanalyzed())
			},
		},
		TestCase{
			Name:    "half-open breaker lets a burst wait for the probe",
			Config:  paranoid,
			Options: []Option{WithBreakerOpenPeriod(time.Second)},
			Setup: func(h *Harness) {
				setupTrip(h)
				for _, name := range burst {
					addNpm(h, name, Delayed(Clean(), 300*time.Millisecond))
				}
			},
			Exec: func(h *Harness) ExecResult {
				tripBreaker(h)
				time.Sleep(1500 * time.Millisecond)

				outcomes := make([]RequestOutcome, len(burst))
				var wg sync.WaitGroup
				for i, name := range burst {
					wg.Go(func() { outcomes[i] = h.Npm().Download(name, "1.0.0") })
				}
				wg.Wait()
				return ExecResult{Requests: outcomes}
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				for i, r := range res.Requests {
					require.NoError(t, r.Err)
					assert.Equal(t, http.StatusOK, r.StatusCode, "burst request %d", i)
				}
				for _, name := range burst {
					assert.Equal(t, 1, h.Analyzer.AnalyzedCount(name, "1.0.0"))
				}
			},
		},
	)
	RunCases(t, cases)
}

func lastRequest(t *testing.T, res ExecResult) RequestOutcome {
	t.Helper()
	require.NotEmpty(t, res.Requests)
	last := res.Requests[len(res.Requests)-1]
	require.NoError(t, last.Err)
	return last
}

func assertNoVerdictBlock(t *testing.T, h *Harness, r RequestOutcome, ecosystem packagev1.Ecosystem, name, version string) {
	t.Helper()
	assert.Equal(t, http.StatusServiceUnavailable, r.StatusCode)
	assert.True(t, r.Blocked)
	assert.Contains(t, r.Body, "could not get a malware verdict")
	want := &proxy.BlockContext{Ecosystem: ecosystem, PackageName: name, PackageVersion: version}
	assert.Equal(t, []Block{{Reason: proxy.BlockReasonNoVerdict, Context: want}}, h.Blocks())
	assert.Equal(t, 1, h.Stats().BlockedCount)

	events := h.Audit.Events(audit.EventTypeNoVerdictBlocked)
	require.NotEmpty(t, events)
	assert.Equal(t, name, events[0].PackageVersion.GetPackage().GetName())
	assert.Equal(t, version, events[0].PackageVersion.GetVersion())
	assert.Error(t, events[0].Error)
}

func assertUnanalyzed(t *testing.T, h *Harness, ecosystem packagev1.Ecosystem, name, version string) {
	t.Helper()
	unanalyzed := h.Unanalyzed()
	require.Len(t, unanalyzed, 1)
	assert.Equal(t, ecosystem, unanalyzed[0].GetPackage().GetEcosystem())
	assert.Equal(t, name, unanalyzed[0].GetPackage().GetName())
	assert.Equal(t, version, unanalyzed[0].GetVersion())
	assert.Zero(t, h.Stats().TotalAnalyzed, "a failed analysis is not counted as analyzed")
}

// A host the interceptors observe but never MITM (test.pypi.org) is tunneled via
// CONNECT. The override must route that tunnel to the mock so no proxy path
// escapes to the real network.
func TestProxyFlow_NonMitmHostStaysHermetic(t *testing.T) {
	applyConfig(t, nil)

	h := New(t)
	defer h.Close()

	_, _ = h.RawClient().Get("https://test.pypi.org/simple/requests/")

	assert.Contains(t, h.DialedAddrs(), "test.pypi.org:443",
		"non-MITM CONNECT tunnel must be dialed through the mock override")
}

func TestProxyFlow_RegistryIdentityPolicy(t *testing.T) {
	var cases []TestCase
	for _, endpoint := range []struct {
		name string
		host string
		path string
	}{
		{name: "PyPI artifact", host: "files.pythonhosted.org", path: "/packages/invalid.whl"},
		{name: "PyPI Simple API artifact", host: "pypi.org", path: "/simple/demo/invalid.whl"},
		{name: "npm artifact", host: "registry.npmjs.org", path: "/demo/-/invalid.tgz"},
		{name: "wheel with extra components", host: "files.pythonhosted.org", path: "/packages/pkg-1.0.0-1local-1-py3-none-any.whl"},
	} {
		for _, mode := range []struct {
			name     string
			paranoid bool
		}{
			{name: "default"},
			{name: "paranoid", paranoid: true},
		} {
			cases = append(cases, TestCase{
				Name: endpoint.name + " in " + mode.name + " mode",
				Config: func(rc *config.RuntimeConfig) {
					rc.Config.Paranoid = mode.paranoid
					rc.Config.DependencyCooldown = config.DependencyCooldownConfig{Enabled: true, Days: 30}
				},
				Exec: func(h *Harness) ExecResult {
					var res ExecResult
					res.add(h.get("https://"+endpoint.host+endpoint.path, nil))
					return res
				},
				Assert: func(t *testing.T, h *Harness, res ExecResult) {
					require.Len(t, res.Requests, 1)
					require.NoError(t, res.Requests[0].Err)
					assert.Equal(t, mode.paranoid, res.Blocked())
					assert.Equal(t, !mode.paranoid, h.Registry.Requested(endpoint.host, endpoint.path))
					assert.Empty(t, h.Analyzer.Calls())
					if mode.paranoid {
						assert.Contains(t, res.Requests[0].Body, "could not identify the package")
					}
				},
			})
		}
	}
	cases = append(cases, TestCase{
		Name: "paranoid mode permits a clean PyPI install",
		Config: func(rc *config.RuntimeConfig) {
			rc.Config.Paranoid = true
		},
		Setup: func(h *Harness) {
			h.Registry.AddPypi(PypiPackage{Name: "demo", Versions: []PypiVersion{{Version: "1.0.0", PublishedAt: old()}}})
			h.Analyzer.SetPypi("demo", "1.0.0", Clean())
		},
		Exec: func(h *Harness) ExecResult { return h.Pypi().Install("demo", "1.0.0") },
		Assert: func(t *testing.T, h *Harness, res ExecResult) {
			assert.False(t, res.Blocked())
			assert.Equal(t, 1, h.Analyzer.AnalyzedCount("demo", "1.0.0"))
		},
	})
	RunCases(t, cases)
}

func TestProxyFlow_NpmRegistryAPI(t *testing.T) {
	var cases []TestCase
	for _, path := range []string{"/-/v1/search", "/-/package/demo/dist-tags", "/-/package/@scope/demo/dist-tags", "/-/ping"} {
		cases = append(cases, TestCase{
			Name: path,
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.Paranoid = true
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{Enabled: true, Days: 2}
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.get("https://registry.npmjs.org"+path, nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.Len(t, res.Requests, 1)
				require.NoError(t, res.Requests[0].Err)
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.Requested("registry.npmjs.org", path))
				assert.Empty(t, h.Analyzer.Calls())
				assert.Empty(t, h.CooldownBlocks())
			},
		})
	}
	RunCases(t, cases)
}

func TestProxyFlow_PypiCoreMetadata(t *testing.T) {
	const filename = "demo-1.0.0-py3-none-any.whl"
	const filePath = "/packages/source/d/demo/" + filename
	const metadata = "Metadata-Version: 2.1\nName: demo\nVersion: 1.0.0\n\n"
	var cases []TestCase
	for _, tt := range []struct {
		name    string
		verdict Verdict
		blocked bool
	}{
		{name: "clean wheel", verdict: Clean()},
		{name: "malicious wheel", verdict: VerifiedMalware(), blocked: true},
	} {
		cases = append(cases, TestCase{
			Name: tt.name,
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.Paranoid = true
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{Enabled: true, Days: 2}
			},
			Setup: func(h *Harness) {
				h.Registry.AddPypi(PypiPackage{Name: "demo", Versions: []PypiVersion{{
					Version: "1.0.0", PublishedAt: old(), Filename: filename, CoreMetadata: []byte(metadata),
				}}})
				h.Analyzer.SetPypi("demo", "1.0.0", tt.verdict)
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				simple := h.Pypi().FetchSimple("demo")
				require.NoError(h.t, simple.Outcome.Err)
				require.Equal(h.t, http.StatusOK, simple.Outcome.StatusCode)
				require.Len(h.t, simple.Files, 1)
				require.Contains(h.t, simple.Outcome.Body, `"core-metadata":true`)
				res.add(simple.Outcome)
				core := h.Pypi().Download(simple.Files[0].URL + ".metadata")
				require.NoError(h.t, core.Err)
				require.Equal(h.t, http.StatusOK, core.StatusCode)
				require.Equal(h.t, metadata, core.Body)
				require.Empty(h.t, h.Analyzer.Calls())
				res.add(core)
				res.add(h.Pypi().Download(simple.Files[0].URL))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.Len(t, res.Requests, 3)
				require.NoError(t, res.Requests[2].Err)
				assert.Equal(t, tt.blocked, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("demo", "1.0.0"))
				assert.True(t, h.Registry.Requested("files.pythonhosted.org", filePath+".metadata"))
				assert.Equal(t, !tt.blocked, h.Registry.Requested("files.pythonhosted.org", filePath))
				if !tt.blocked {
					assert.Equal(t, http.StatusOK, res.Requests[2].StatusCode)
				}
			},
		})
	}
	RunCases(t, cases)
}

func TestProxyFlow_PypiVersionNormalization(t *testing.T) {
	var cases []TestCase
	for _, version := range []struct {
		raw  string
		want string
	}{
		{raw: "0!1.0", want: "1.0"},
		{raw: "1.0RC1", want: "1.0rc1"},
		{raw: "1.0.0", want: "1.0.0"},
	} {
		for _, suffix := range []string{".tar.gz", "-1local-py3-none-any.whl"} {
			path := "/packages/demo-" + version.raw + suffix
			cases = append(cases, TestCase{
				Name: path,
				Setup: func(h *Harness) {
					h.Analyzer.SetPypi("demo", version.want, VerifiedMalware())
				},
				Exec: func(h *Harness) ExecResult {
					var res ExecResult
					res.add(h.get("https://files.pythonhosted.org"+path, nil))
					return res
				},
				Assert: func(t *testing.T, h *Harness, res ExecResult) {
					assert.True(t, res.Blocked())
					assert.Equal(t, 1, h.Analyzer.AnalyzedCount("demo", version.want))
					assert.Len(t, h.Analyzer.Calls(), 1)
					assert.False(t, h.Registry.Requested("files.pythonhosted.org", path))
				},
			})
		}
	}
	RunCases(t, cases)
}

func TestProxyFlow_Pypi(t *testing.T) {
	RunCases(t, []TestCase{
		{
			Name: "epoch sdist malware is blocked",
			Setup: func(h *Harness) {
				h.Analyzer.SetPypi("epoch-canary", "1!2.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.get("https://files.pythonhosted.org/packages/source/epoch_canary-1!2.0.tar.gz", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("epoch-canary", "1!2.0"))
				assert.False(t, h.Registry.Requested("files.pythonhosted.org", "/packages/source/epoch_canary-1!2.0.tar.gz"))
			},
		},
		{
			Name: "wheel malware with a build suffix is blocked",
			Setup: func(h *Harness) {
				h.Analyzer.SetPypi("wheel-canary", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.get("https://files.pythonhosted.org/packages/source/wheel_canary-1.0.0-1local-py3-none-any.whl", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("wheel-canary", "1.0.0"))
				assert.Len(t, h.Analyzer.Calls(), 1)
				assert.False(t, h.Registry.Requested("files.pythonhosted.org", "/packages/source/wheel_canary-1.0.0-1local-py3-none-any.whl"))
			},
		},
		{
			Name:   "cooldown removes a recent epoch release",
			Config: cooldownEnabled(2),
			Setup: func(h *Harness) {
				h.Registry.AddPypi(PypiPackage{Name: "epoch_canary", Versions: []PypiVersion{
					{Version: "2.0", PublishedAt: old()},
					{Version: "1!2.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().Install("epoch_canary", "1!2.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				simple := h.Pypi().FetchSimple("epoch_canary")
				assert.False(t, simple.HasVersion("epoch_canary", "1!2.0"))
				assert.True(t, simple.HasVersion("epoch_canary", "2.0"))
				assert.Empty(t, h.Analyzer.Calls())
			},
		},
		{
			Name: "clean package is analyzed and allowed",
			Setup: func(h *Harness) {
				h.Registry.AddPypi(PypiPackage{Name: "requests",
					Versions: []PypiVersion{{Version: "2.0.0", PublishedAt: old()}}})
				h.Analyzer.SetPypi("requests", "2.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().Install("requests", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("requests", "2.0.0"))
			},
		},
		{
			Name: "verified malware is blocked",
			Setup: func(h *Harness) {
				h.Registry.AddPypi(PypiPackage{Name: "evil",
					Versions: []PypiVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetPypi("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().Install("evil", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Len(t, h.BlockedPackages(), 1)
			},
		},
		{
			Name:   "cooldown strips in-window version with name normalization",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddPypi(PypiPackage{Name: "Flask_Thing", Versions: []PypiVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().Install("Flask_Thing", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				simple := h.Pypi().FetchSimple("Flask_Thing")
				assert.False(t, simple.HasVersion("Flask_Thing", "2.0.0"), "in-window version must be stripped")
				assert.True(t, simple.HasVersion("Flask_Thing", "1.0.0"), "out-of-window version must survive")
			},
		},
		{
			Name:   "cooldown records withheld versions while eligible remain",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddPypi(PypiPackage{Name: "requests", Versions: []PypiVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().Install("requests", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Equal(t, 0, h.Stats().CooldownBlockedCount, "eligible versions remain, not a block")
				assert.Empty(t, h.CooldownBlocks())

				withheld := h.CooldownWithheld()
				assert.Len(t, withheld, 1)
				assert.Equal(t, "requests", withheld[0].Name)
				assert.Len(t, withheld[0].Versions, 1)
				assert.Equal(t, "2.0.0", withheld[0].Versions[0].Version)
				assert.Positive(t, withheld[0].Versions[0].DaysLeft)
			},
		},
		{
			Name:   "cooldown records a withheld hint when an undated file survives",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddPypi(PypiPackage{Name: "requests", Versions: []PypiVersion{
					{Version: "1.0.0", NoUploadTime: true},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
				h.Analyzer.SetPypi("requests", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().Install("requests", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())

				simple := h.Pypi().FetchSimple("requests")
				assert.False(t, simple.HasVersion("requests", "2.0.0"), "the strip removes the in-window file")
				assert.True(t, simple.HasVersion("requests", "1.0.0"), "the strip keeps the undated file")
				assert.Empty(t, h.CooldownBlocks(), "the undated file stays installable")

				withheld := h.CooldownWithheld()
				require.Len(t, withheld, 1)
				assert.Equal(t, "requests", withheld[0].Name)
				require.Len(t, withheld[0].Versions, 1)
				assert.Equal(t, "2.0.0", withheld[0].Versions[0].Version)
			},
		},
	})
}

func TestProxyFlow_Go(t *testing.T) {
	RunCases(t, []TestCase{
		{
			Name: "clean module is analyzed and allowed",
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/m",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/m", "v1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("example.com/m", "v1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("example.com/m", "v1.0.0"))
				assert.True(t, h.Registry.DownloadedGoZip("example.com/m", "v1.0.0"))
				assert.GreaterOrEqual(t, h.Stats().AllowedCount, 1)
			},
		},
		{
			Name: "verified malware is blocked at the zip download",
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/evil",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/evil", "v1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("example.com/evil", "v1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.False(t, h.Registry.DownloadedGoZip("example.com/evil", "v1.0.0"),
					"blocked module source must never reach the client")
				assert.Len(t, h.BlockedPackages(), 1)
			},
		},
		{
			Name: "metadata requests are not analyzed",
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/m",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Go().FetchInfo("example.com/m", "v1.0.0"))
				res.add(h.Go().FetchMod("example.com/m", "v1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Empty(t, h.Analyzer.Calls(), "info/mod metadata must not trigger analysis")
			},
		},
		{
			Name: "case-escaped module path is decoded before analysis",
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "github.com/BurntSushi/toml",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("github.com/BurntSushi/toml", "v1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("github.com/BurntSushi/toml", "v1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked(), "verdict keyed by decoded module path must match")
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("github.com/BurntSushi/toml", "v1.0.0"))
			},
		},
		{
			Name: "suspicious module blocked when user declines",
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/maybe",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/maybe", "v1.0.0", Suspicious())
				h.Confirm.AutoDeny()
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("example.com/maybe", "v1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Len(t, h.Confirm.Prompts(), 1)
				assert.False(t, h.Registry.DownloadedGoZip("example.com/maybe", "v1.0.0"))
			},
		},
		{
			Name:   "cooldown blocks in-window version at the zip download",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/fresh",
					Versions: []GoVersion{{Version: "v1.1.0", PublishedAt: recent()}}})
				h.Analyzer.SetGo("example.com/fresh", "v1.1.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("example.com/fresh", "v1.1.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.False(t, h.Registry.DownloadedGoZip("example.com/fresh", "v1.1.0"))
				assert.GreaterOrEqual(t, h.Stats().CooldownBlockedCount, 1)

				var found bool
				for _, b := range h.CooldownBlocks() {
					if b.Name == "example.com/fresh" && b.Version == "v1.1.0" {
						found = true
					}
				}
				assert.True(t, found, "in-window version should be recorded as a cooldown block")
			},
		},
		{
			Name:   "cooldown allows out-of-window version",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/m",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/m", "v1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("example.com/m", "v1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedGoZip("example.com/m", "v1.0.0"))
				assert.Equal(t, 0, h.Stats().CooldownBlockedCount)
			},
		},
		{
			Name:   "cooldown side-fetches publish time when .info was cached locally",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/fresh",
					Versions: []GoVersion{{Version: "v1.1.0", PublishedAt: recent()}}})
				h.Analyzer.SetGo("example.com/fresh", "v1.1.0", Clean())
			},
			Exec: func(h *Harness) ExecResult {
				// Zip fetched without a prior .info through the proxy (go
				// served .info from its local module cache): the interceptor
				// must fetch the publish time out-of-band and still block.
				res := ExecResult{}
				res.add(h.Go().DownloadZip("example.com/fresh", "v1.1.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked(), "cooldown must block via the out-of-band .info fetch")
				assert.GreaterOrEqual(t, h.Stats().CooldownBlockedCount, 1)
				assert.Empty(t, h.Analyzer.Calls(), "blocked before malware analysis")
			},
		},
		{
			Name: "module served under a GOPROXY base path is analyzed and blocked",
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/prefixed",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/prefixed", "v1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Go().DownloadZipVia("https://corp.example.com/goproxy", "example.com/prefixed", "v1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked(), "base path must be stripped so the verdict applies")
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("example.com/prefixed", "v1.0.0"))
			},
		},
		{
			Name:    "GOPROXY base path under the public proxy is analyzed and blocked",
			Options: []Option{WithGoProxyURLs("https://proxy.golang.org/goproxy")},
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/prefixed",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/prefixed", "v1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Go().DownloadZipVia("https://proxy.golang.org/goproxy", "example.com/prefixed", "v1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked(), "the longest base path must win, so the module name has no base path in it")
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("example.com/prefixed", "v1.0.0"))
			},
		},
		{
			Name:    "nested GOPROXY bases that read one request as two modules block it",
			Options: []Option{WithGoProxyURLs("https://proxy.golang.org/example.com", "https://proxy.golang.org")},
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/github.com/evil",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/github.com/evil", "v1.0.0", VerifiedMalware())
				h.Analyzer.SetGo("github.com/evil", "v1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Go().DownloadZip("example.com/github.com/evil", "v1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.True(t, res.Blocked(), "PMG cannot tell which base go used, so it must not pick one module")
				assert.False(t, h.Registry.DownloadedGoZip("example.com/github.com/evil", "v1.0.0"))
				assert.Empty(t, h.Analyzer.Calls(), "PMG blocks before analysis, so the verdict of either module does not matter")
			},
		},
		{
			Name:    "nested GOPROXY bases block an ambiguous request whichever module is malicious",
			Options: []Option{WithGoProxyURLs("https://proxy.golang.org/example.com", "https://proxy.golang.org")},
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/github.com/evil",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/github.com/evil", "v1.0.0", Clean())
				h.Analyzer.SetGo("github.com/evil", "v1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Go().DownloadZip("example.com/github.com/evil", "v1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.True(t, res.Blocked())
				assert.False(t, h.Registry.DownloadedGoZip("example.com/github.com/evil", "v1.0.0"))
				assert.Empty(t, h.Analyzer.Calls(), "PMG blocks before analysis, so the verdict of either module does not matter")
			},
		},
		{
			Name:    "a nested GOPROXY base that cannot parse the request does not hide the module",
			Options: []Option{WithGoProxyURLs("https://proxy.golang.org/example.com", "https://proxy.golang.org")},
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/evil",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/evil", "v1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Go().DownloadZip("example.com/evil", "v1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.True(t, res.Blocked(), "the root base reads the module that the nested base cannot")
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("example.com/evil", "v1.0.0"))
				assert.False(t, h.Registry.DownloadedGoZip("example.com/evil", "v1.0.0"))
			},
		},
		{
			Name:    "GOPROXY base with an escaped trailing slash matches the path go sends",
			Options: []Option{WithGoProxyURLs("https://corp.example.com/goproxy%2F")},
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/evil",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/evil", "v1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				// go trims the decoded trailing slash, so the escaped base
				// disappears from the request path.
				res := ExecResult{}
				res.add(h.Go().DownloadZipVia("https://corp.example.com/goproxy", "example.com/evil", "v1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("example.com/evil", "v1.0.0"))
				assert.False(t, h.Registry.Requested("corp.example.com", "/goproxy/example.com/evil/@v/v1.0.0.zip"))
			},
		},
		{
			Name: "repeated zip request for a blocked module records the verdict once",
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/evil",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("example.com/evil", "v1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				// go re-requests a failed zip during go get's load phase; the
				// repeat must not double-count stats or re-run analysis.
				res := ExecResult{}
				res.add(h.Go().DownloadZip("example.com/evil", "v1.0.0"))
				res.add(h.Go().DownloadZip("example.com/evil", "v1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Requests[0].Blocked)
				assert.True(t, res.Requests[1].Blocked)
				assert.Len(t, h.BlockedPackages(), 1, "repeat request must not duplicate the blocked record")
				assert.Equal(t, 1, h.Stats().BlockedCount)
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("example.com/evil", "v1.0.0"))
			},
		},
		{
			Name: "trusted mixed-case module path skips analysis",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.TrustedPackages = []config.TrustedPackage{{Purl: "pkg:golang/github.com/BurntSushi/toml@v1.4.0"}}
			},
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "github.com/BurntSushi/toml",
					Versions: []GoVersion{{Version: "v1.4.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("github.com/BurntSushi/toml", "v1.4.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("github.com/BurntSushi/toml", "v1.4.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedGoZip("github.com/BurntSushi/toml", "v1.4.0"))
				assert.Empty(t, h.Analyzer.Calls())
			},
		},
		{
			Name: "trusted lower-case module path does not trust the mixed-case module",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.TrustedPackages = []config.TrustedPackage{{Purl: "pkg:golang/github.com/burntsushi/toml@v1.4.0"}}
			},
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "github.com/BurntSushi/toml",
					Versions: []GoVersion{{Version: "v1.4.0", PublishedAt: old()}}})
				h.Analyzer.SetGo("github.com/BurntSushi/toml", "v1.4.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("github.com/BurntSushi/toml", "v1.4.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.False(t, h.Registry.DownloadedGoZip("github.com/BurntSushi/toml", "v1.4.0"))
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("github.com/BurntSushi/toml", "v1.4.0"))
			},
		},
		{
			Name: "toolchain module is allowed without analysis",
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "golang.org/toolchain",
					Versions: []GoVersion{{Version: "v0.0.1-go1.24.0.linux-amd64", PublishedAt: recent()}}})
			},
			Exec: func(h *Harness) ExecResult {
				return h.Go().Install("golang.org/toolchain", "v0.0.1-go1.24.0.linux-amd64")
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedGoZip("golang.org/toolchain", "v0.0.1-go1.24.0.linux-amd64"))
				assert.Empty(t, h.Analyzer.Calls(), "toolchain rides on Go's own checksum-db verification")
			},
		},
		{
			Name: "proxied checksum-database traffic passes through",
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://proxy.golang.org/sumdb/sum.golang.org/supported", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Empty(t, h.Analyzer.Calls())
			},
		},
	})
}

func blockedBody(res ExecResult) string {
	for _, r := range res.Requests {
		if r.Blocked {
			return r.Body
		}
	}
	return ""
}

func npmMetadataFromResult(t *testing.T, res ExecResult) NpmMetadata {
	t.Helper()
	require.Len(t, res.Requests, 1)
	require.NoError(t, res.Requests[0].Err)
	meta := NpmMetadata{Outcome: res.Requests[0]}
	require.NoError(t, json.Unmarshal([]byte(res.Requests[0].Body), &meta))
	return meta
}

func TestProxyFlow_Cargo(t *testing.T) {
	RunCases(t, []TestCase{
		{
			Name: "clean crate is analyzed and allowed",
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "serde",
					Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetCargo("serde", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("serde", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("serde", "1.0.0"))
				assert.True(t, h.Registry.DownloadedCrate("serde", "1.0.0"))
				assert.GreaterOrEqual(t, h.Stats().AllowedCount, 1)
			},
		},
		{
			Name: "verified malware is blocked before download",
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "evil",
					Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetCargo("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("evil", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.False(t, h.Registry.DownloadedCrate("evil", "1.0.0"))
				assert.Len(t, h.BlockedPackages(), 1)
			},
		},
		{
			Name: "suspicious crate blocked when user declines",
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "maybe",
					Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetCargo("maybe", "1.0.0", Suspicious())
				h.Confirm.AutoDeny()
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("maybe", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Len(t, h.Confirm.Prompts(), 1)
				assert.False(t, h.Registry.DownloadedCrate("maybe", "1.0.0"))
			},
		},
		{
			Name: "suspicious crate allowed when user confirms",
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "maybe",
					Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetCargo("maybe", "1.0.0", Suspicious())
				h.Confirm.AutoApprove()
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("maybe", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Len(t, h.Confirm.Prompts(), 1)
				assert.True(t, h.Registry.DownloadedCrate("maybe", "1.0.0"))
				assert.GreaterOrEqual(t, h.Stats().ConfirmedCount, 1)
			},
		},
		{
			Name:   "paranoid mode blocks suspicious without prompting",
			Config: func(rc *config.RuntimeConfig) { rc.Config.Paranoid = true },
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "maybe",
					Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetCargo("maybe", "1.0.0", Suspicious())
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("maybe", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Empty(t, h.Confirm.Prompts())
			},
		},
		{
			Name:   "cooldown strips in-window version from the index",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "serde", Versions: []CargoVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
				h.Analyzer.SetCargo("serde", "1.0.0", Clean())
				h.Analyzer.SetCargo("serde", "2.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("serde", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				index := h.Cargo().FetchIndex("serde")
				assert.False(t, index.HasVersion("2.0.0"), "in-window version must be stripped")
				assert.True(t, index.HasVersion("1.0.0"), "out-of-window version must survive")
				assert.False(t, h.Registry.DownloadedCrate("serde", "2.0.0"))

				withheld := h.CooldownWithheld()
				assert.Len(t, withheld, 1)
				assert.Equal(t, "serde", withheld[0].Name)
			},
		},
		{
			Name:           "cooldown records a blocked pinned version",
			Config:         cooldownEnabled(7),
			PinnedVersions: map[string]string{"serde": "2.0.0"},
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "serde", Versions: []CargoVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("serde", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.GreaterOrEqual(t, h.Stats().CooldownBlockedCount, 1)
				blocks := h.CooldownBlocks()
				var found bool
				for _, b := range blocks {
					if b.Name == "serde" && b.Version == "2.0.0" {
						found = true
					}
				}
				assert.True(t, found, "pinned in-window version should be recorded as a cooldown block")
				assert.Empty(t, h.CooldownWithheld(), "a definite block must not also be recorded as withheld")
			},
		},
		{
			// Models a Cargo.lock build: cargo downloads the locked version
			// without an index fetch on the wire, so the publish time comes
			// from the out-of-band index fetch.
			Name:   "cooldown blocks a lockfile download via out-of-band publish time",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "fresh",
					Versions: []CargoVersion{{Version: "1.1.0", PublishedAt: recent()}}})
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Cargo().Download("fresh", "1.1.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Equal(t, http.StatusForbidden, res.Requests[0].StatusCode)
				assert.GreaterOrEqual(t, h.Stats().CooldownBlockedCount, 1)
				assert.Empty(t, h.Analyzer.Calls(), "blocked download must not reach the analyzer")
			},
		},
		{
			Name:   "cooldown fails open without a publish time and analysis still runs",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "nodate",
					Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: recent(), NoPubTime: true}}})
				h.Analyzer.SetCargo("nodate", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Cargo().Download("nodate", "1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("nodate", "1.0.0"))
				assert.Equal(t, 0, h.Stats().CooldownBlockedCount)
			},
		},
		{
			Name: "trusted crate waives both cooldown and malware analysis",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{Enabled: true, Days: 7}
				rc.Config.TrustedPackages = []config.TrustedPackage{{Purl: "pkg:cargo/internal-sdk"}}
			},
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "internal-sdk",
					Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: recent()}}})
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("internal-sdk", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedCrate("internal-sdk", "1.0.0"), "trusted crate must bypass an active cooldown window")
				assert.Empty(t, h.Analyzer.Calls(), "trusted crate must bypass malware analysis")
			},
		},
		{
			Name: "canonical-case crate download is analyzed under its normalized name",
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "Inflector",
					Versions: []CargoVersion{{Version: "0.11.4", PublishedAt: old()}}})
				h.Analyzer.SetCargo("Inflector", "0.11.4", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Cargo().Download("Inflector", "0.11.4"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("inflector", "0.11.4"))
			},
		},
		{
			// A canonical-case PURL must exempt the crate on both paths: index
			// filtering (lowercase index name) and the canonical-case download.
			Name: "canonical-case trusted purl applies across index and download",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{Enabled: true, Days: 7}
				rc.Config.TrustedPackages = []config.TrustedPackage{{Purl: "pkg:cargo/Inflector"}}
			},
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "Inflector",
					Versions: []CargoVersion{{Version: "0.12.0", PublishedAt: recent()}}})
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("Inflector", "0.12.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedCrate("Inflector", "0.12.0"), "trusted crate must survive cooldown and download")
				assert.Empty(t, h.Analyzer.Calls(), "trusted crate must bypass malware analysis")
			},
		},
		{
			// The token-bearing API host must never be MITM'd: cargo publish/login
			// send registry credentials there.
			Name: "crates.io API host is tunneled without interception",
			Exec: func(h *Harness) ExecResult {
				_, _ = h.RawClient().Get("https://crates.io/api/v1/crates/serde")
				return ExecResult{}
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Contains(t, h.DialedAddrs(), "crates.io:443",
					"API traffic must go through an opaque CONNECT tunnel")
				assert.Empty(t, h.Analyzer.Calls())
			},
		},
		{
			// cargo revalidates its index cache with conditional requests; the
			// cooldown must force a full response and keep cargo from caching a
			// filtered body against upstream validators.
			Name:   "cooldown makes index requests unconditional and the filtered response uncacheable",
			Config: cooldownEnabled(7),
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "fresh", Versions: []CargoVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "1.1.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://index.crates.io/"+cargoTestIndexPath("fresh"), map[string]string{
					"If-None-Match":     `"cached"`,
					"If-Modified-Since": "Mon, 02 Jan 2006 15:04:05 GMT",
				}))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				upstream, ok := h.Registry.RequestForPath("/" + cargoTestIndexPath("fresh"))
				require.True(t, ok)
				assert.Empty(t, upstream.Headers.Get("If-None-Match"))
				assert.Empty(t, upstream.Headers.Get("If-Modified-Since"))

				out := res.Requests[0]
				require.NoError(t, out.Err)
				assert.NotContains(t, out.Body, `"vers":"1.1.0"`)
				assert.Equal(t, "no-store", out.Headers.Get("Cache-Control"))
				assert.Empty(t, out.Headers.Get("ETag"), "filtered body must carry no upstream validator")
			},
		},
		// Setup and Assert must share one publish time. Two old() reads can
		// straddle a whole-second boundary and break the byte-identical check.
		func() TestCase {
			pub, rec := old(), recent()
			return TestCase{
				// Surviving lines must be byte-identical to upstream so cargo's
				// cksum verification of downloaded crates stays intact.
				Name:   "cooldown keeps surviving index lines byte-identical",
				Config: cooldownEnabled(7),
				Setup: func(h *Harness) {
					h.Registry.AddCargo(CargoCrate{Name: "fresh", Versions: []CargoVersion{
						{Version: "1.0.0", PublishedAt: pub},
						{Version: "1.1.0", PublishedAt: rec},
					}})
				},
				Exec: func(h *Harness) ExecResult { return ExecResult{} },
				Assert: func(t *testing.T, h *Harness, res ExecResult) {
					index := h.Cargo().FetchIndex("fresh")
					require.NoError(t, index.Outcome.Err)

					survivorOnly := buildCargoIndex(CargoCrate{Name: "fresh", Versions: []CargoVersion{
						{Version: "1.0.0", PublishedAt: pub},
					}})
					assert.Equal(t, string(survivorOnly), index.Outcome.Body)
				},
			}
		}(),
		{
			Name: "index config.json passes through unmodified",
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://index.crates.io/config.json", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				out := res.Requests[0]
				require.NoError(t, out.Err)
				assert.Equal(t, 200, out.StatusCode)
				assert.Contains(t, out.Body, `"dl"`)
				assert.Empty(t, h.Analyzer.Calls())
			},
		},
		{
			Name: "direct CDN crate path is analyzed and blocked",
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "evil",
					Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetCargo("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://static.crates.io/crates/evil/evil-1.0.0.crate", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("evil", "1.0.0"))
			},
		},
		{
			Name: "cooldown skip-listed version survives stripping and is still analyzed",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{
					Enabled: true, Days: 7,
					Skip: []config.TrustedPackage{{Purl: "pkg:cargo/fresh@1.1.0"}},
				}
			},
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "fresh", Versions: []CargoVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "1.1.0", PublishedAt: recent()},
				}})
				h.Analyzer.SetCargo("fresh", "1.1.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Cargo().Install("fresh", "1.1.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.DownloadedCrate("fresh", "1.1.0"), "skip-listed version must install during its window")
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("fresh", "1.1.0"), "cooldown skip must not waive malware analysis")
			},
		},
	})
}

func TestProxyFlow_AdvisoryMessage(t *testing.T) {
	RunCases(t, []TestCase{
		{
			Name: "malware block body carries advisory message",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.AdvisoryMessage = "Report false positives in #security-help"
			},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "evil", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().Install("evil", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Contains(t, blockedBody(res), "Report false positives in #security-help")
			},
		},
		{
			Name: "go cooldown block body carries advisory message",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{Enabled: true, Days: 7}
				rc.Config.AdvisoryMessage = "Request an exemption at go/pmg-exceptions"
			},
			Setup: func(h *Harness) {
				h.Registry.AddGoModule(GoModule{Path: "example.com/fresh",
					Versions: []GoVersion{{Version: "v1.0.0", PublishedAt: recent()}}})
			},
			Exec: func(h *Harness) ExecResult { return h.Go().Install("example.com/fresh", "v1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Contains(t, blockedBody(res), "Request an exemption at go/pmg-exceptions")
			},
		},
		{
			Name: "cargo cooldown block body carries advisory message",
			Config: func(rc *config.RuntimeConfig) {
				rc.Config.DependencyCooldown = config.DependencyCooldownConfig{Enabled: true, Days: 7}
				rc.Config.AdvisoryMessage = "Request an exemption at go/pmg-exceptions"
			},
			Setup: func(h *Harness) {
				h.Registry.AddCargo(CargoCrate{Name: "fresh",
					Versions: []CargoVersion{{Version: "1.0.0", PublishedAt: recent()}}})
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Cargo().Download("fresh", "1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Contains(t, blockedBody(res), "Request an exemption at go/pmg-exceptions")
			},
		},
	})
}

func TestProxyFlow_CustomNpm(t *testing.T) {
	const npmHost = "packages.example.test"
	const npmBase = "https://packages.example.test/npm/team"
	const downloadBase = "https://packages.example.test/download"

	RunCases(t, []TestCase{
		{
			Name:   "clean package via custom npm prefix is allowed",
			Config: customRegistry("company-npm", "npm", npmBase),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm(npmHost, "/npm/team")
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().InstallFrom(npmBase, "left-pad", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("left-pad", "1.0.0"))
				assert.True(t, h.Registry.Requested(npmHost, "/npm/team/left-pad/-/left-pad-1.0.0.tgz"))
			},
		},
		{
			Name:   "custom npm prefix blocks malware",
			Config: customRegistry("company-npm", "npm", npmBase),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm(npmHost, "/npm/team")
				h.Registry.AddNpm(NpmPackage{Name: "evil", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().InstallFrom(npmBase, "evil", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("evil", "1.0.0"))
				assert.False(t, h.Registry.Requested(npmHost, "/npm/team/evil/-/evil-1.0.0.tgz"))
			},
		},
		{
			Name:   "cooldown strips in-window version on custom npm metadata",
			Config: combineConfig(customRegistry("company-npm", "npm", npmBase), cooldownEnabled(7)),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm(npmHost, "/npm/team")
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult { return h.Npm().InstallFrom(npmBase, "left-pad", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				meta := h.Npm().FetchMetadataFrom(npmBase, "left-pad")
				assert.False(t, meta.HasVersion("2.0.0"), "in-window version must be stripped")
				assert.True(t, meta.HasVersion("1.0.0"), "out-of-window version must survive")
				assert.False(t, h.Registry.Requested(npmHost, "/npm/team/left-pad/-/left-pad-2.0.0.tgz"))
			},
		},
		{
			Name:   "cooldown handles an encoded scoped package on a custom npm prefix",
			Config: combineConfig(customRegistry("company-npm", "npm", npmBase), cooldownEnabled(7)),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm(npmHost, "/npm/team")
				h.Registry.AddNpm(NpmPackage{Name: "@scope/demo", DistTagLatest: "2.0.0", Versions: []NpmVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Npm().FetchMetadataFrom(npmBase, "@scope%2Fdemo").Outcome)
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				meta := npmMetadataFromResult(t, res)
				assert.False(t, meta.HasVersion("2.0.0"), "in-window version must be stripped")
				assert.True(t, meta.HasVersion("1.0.0"), "out-of-window version must survive")
				assert.True(t, h.Registry.Requested(npmHost, "/npm/team/@scope/demo"))
			},
		},
		{
			// npm publish issues PUT <base>/<name>, which parses as metadata.
			// Writes must pass through untouched: no cooldown header rewrites,
			// no response modifier, no analysis.
			Name:   "publish-style PUT passes through untouched",
			Config: combineConfig(customRegistry("company-npm", "npm", npmBase), cooldownEnabled(7)),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm(npmHost, "/npm/team")
				// An in-window version: if the write were treated as a metadata
				// read, cooldown would strip it from the response body.
				h.Registry.AddNpm(NpmPackage{Name: "demo", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: recent()}}})
				h.Analyzer.SetNpm("demo", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.do(http.MethodPut, npmBase+"/demo", strings.NewReader(`{"name":"demo"}`), nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Len(t, res.Requests, 1)
				assert.NoError(t, res.Requests[0].Err)
				assert.False(t, res.Blocked())
				assert.Empty(t, h.Analyzer.Calls())
				assert.True(t, h.Registry.Requested(npmHost, "/npm/team/demo"),
					"the PUT must pass through to the registry")
				assert.Contains(t, res.Requests[0].Body, "1.0.0",
					"cooldown must not strip versions from a write response")
			},
		},
		{
			// Opaque download URLs carry no identity. Until metadata-based
			// artifact discovery lands, they must pass through unanalyzed
			// (fail-open), never blocked on a guess. This pins the v1 contract
			// that discovery flips to a block.
			Name:   "opaque npm artifact is allowed without analysis",
			Config: customRegistry("company-npm", "npm", npmBase, downloadBase),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm(npmHost, "/npm/team")
				h.Registry.AddCustomNpm(npmHost, "/download")
				h.Registry.AddNpm(NpmPackage{Name: "demo", DistTagLatest: "1.2.3", Versions: []NpmVersion{
					{Version: "1.2.3", PublishedAt: old(), TarballURL: downloadBase + "/opaque?id=42"},
				}})
				h.Analyzer.SetNpm("demo", "1.2.3", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				meta := h.Npm().FetchMetadataFrom(npmBase, "demo")
				res.add(meta.Outcome)
				res.add(h.get(downloadBase+"/opaque?id=42", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked(), "an opaque download must be allowed, not blocked on a guess")
				assert.Equal(t, 0, h.Analyzer.AnalyzedCount("demo", "1.2.3"))
				assert.True(t, h.Registry.Requested(npmHost, "/download/opaque"), "the download must pass through to the registry")
			},
		},
		{
			Name:   "explicit npm download endpoint receives analysis without metadata",
			Config: customRegistry("company-npm", "npm", npmBase, downloadBase),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm(npmHost, "/npm/team")
				h.Registry.AddCustomNpm(npmHost, "/download")
				h.Analyzer.SetNpm("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Npm().DownloadFrom(downloadBase, "evil", "1.0.0"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("evil", "1.0.0"))
			},
		},
	})
}

func TestProxyFlow_CustomPypi(t *testing.T) {
	const pypiHost = "python.example.test"
	const simpleBase = "https://python.example.test/simple"
	const filesBase = "https://python.example.test/files"

	RunCases(t, []TestCase{
		{
			Name:   "clean package via custom pypi JSON flow is allowed",
			Config: customRegistry("company-pypi", "pypi", simpleBase),
			Setup: func(h *Harness) {
				h.Registry.AddCustomPypi(pypiHost, "/simple")
				h.Registry.AddPypi(PypiPackage{Name: "requests", Versions: []PypiVersion{{Version: "2.0.0", PublishedAt: old()}}})
				h.Analyzer.SetPypi("requests", "2.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().InstallFrom(simpleBase, "requests", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("requests", "2.0.0"))
			},
		},
		{
			Name:   "custom pypi JSON flow blocks malware",
			Config: customRegistry("company-pypi", "pypi", simpleBase),
			Setup: func(h *Harness) {
				h.Registry.AddCustomPypi(pypiHost, "/simple")
				h.Registry.AddPypi(PypiPackage{Name: "evil", Versions: []PypiVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetPypi("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().InstallFrom(simpleBase, "evil", "1.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("evil", "1.0.0"))
			},
		},
		{
			Name:   "cooldown strips in-window version on custom pypi metadata",
			Config: combineConfig(customRegistry("company-pypi", "pypi", simpleBase), cooldownEnabled(7)),
			Setup: func(h *Harness) {
				h.Registry.AddCustomPypi(pypiHost, "/simple")
				h.Registry.AddPypi(PypiPackage{Name: "requests", Versions: []PypiVersion{
					{Version: "1.0.0", PublishedAt: old()},
					{Version: "2.0.0", PublishedAt: recent()},
				}})
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().InstallFrom(simpleBase, "requests", "2.0.0") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				simple := h.Pypi().FetchSimpleFrom(simpleBase, "requests")
				assert.False(t, simple.HasVersion("requests", "2.0.0"), "in-window version must be stripped")
				assert.True(t, simple.HasVersion("requests", "1.0.0"), "out-of-window version must survive")
				assert.False(t, h.Registry.Requested(pypiHost, "/simple/r/requests/requests-2.0.0.tar.gz"),
					"the stripped file must never be requested")
			},
		},
		{
			// The href sits at depth 1 under the "/simple"-ending base, so
			// canonical parsing reads it as a metadata request, not a
			// download: per PEP 503 a bare one-segment path there is always the
			// project index page. Until metadata-based artifact discovery
			// lands, such a download is allowed without analysis. This pins
			// the v1 contract that discovery flips to a block.
			Name:   "depth-1 artifact under a /simple base is allowed without analysis",
			Config: customRegistry("company-pypi", "pypi", simpleBase),
			Setup: func(h *Harness) {
				h.Registry.AddCustomPypi(pypiHost, "/simple")
				h.Registry.AddPypi(PypiPackage{Name: "htmlpkg", Versions: []PypiVersion{
					{Version: "1.0.0", PublishedAt: old(), FileURL: simpleBase + "/htmlpkg-1.0.0.tar.gz"},
				}})
				h.Analyzer.SetPypi("htmlpkg", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get(simpleBase+"/htmlpkg/", map[string]string{"Accept": pypiSimpleHTMLContentType}))
				res.add(h.get(simpleBase+"/htmlpkg-1.0.0.tar.gz", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked(), "an unidentifiable download must be allowed, not blocked on a guess")
				assert.Equal(t, 0, h.Analyzer.AnalyzedCount("htmlpkg", "1.0.0"))
				assert.True(t, h.Registry.Requested(pypiHost, "/simple/htmlpkg-1.0.0.tar.gz"),
					"the download must pass through to the registry")
			},
		},
		{
			// Same fail-open contract as the npm opaque case: no identity in
			// the URL means no analysis until artifact discovery lands.
			Name:   "opaque pypi artifact is allowed without analysis",
			Config: customRegistry("company-pypi", "pypi", simpleBase, filesBase),
			Setup: func(h *Harness) {
				h.Registry.AddCustomPypi(pypiHost, "/simple")
				h.Registry.AddCustomPypi(pypiHost, "/files")
				h.Registry.AddPypi(PypiPackage{Name: "demo", Versions: []PypiVersion{
					{Version: "1.2.3", PublishedAt: old(), FileURL: filesBase + "/opaque?id=42"},
				}})
				h.Analyzer.SetPypi("demo", "1.2.3", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult { return h.Pypi().InstallFrom(simpleBase, "demo", "1.2.3") },
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked(), "an opaque download must be allowed, not blocked on a guess")
				assert.Equal(t, 0, h.Analyzer.AnalyzedCount("demo", "1.2.3"))
				assert.True(t, h.Registry.Requested(pypiHost, "/files/opaque"),
					"the download must pass through to the registry")
			},
		},
		{
			Name:   "explicit pypi download endpoint receives analysis without metadata",
			Config: customRegistry("company-pypi", "pypi", simpleBase, filesBase),
			Setup: func(h *Harness) {
				h.Registry.AddCustomPypi(pypiHost, "/simple")
				h.Registry.AddCustomPypi(pypiHost, "/files")
				h.Analyzer.SetPypi("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.Pypi().Download(filesBase + "/evil-1.0.0.tar.gz"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("evil", "1.0.0"))
			},
		},
	})
}

func TestProxyFlow_CustomRegistryRouting(t *testing.T) {
	RunCases(t, []TestCase{
		{
			// npm and pypi can share one host; same-ecosystem nesting (e.g.
			// /npm plus /npm/team) is rejected at load time as ambiguous.
			Name: "shared host routes npm and pypi by endpoint base path",
			Config: combineConfig(
				customRegistry("team-npm", "npm", "https://shared.example.test/npm/team"),
				customRegistry("company-pypi", "pypi", "https://shared.example.test/pypi/simple"),
			),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm("shared.example.test", "/npm/team")
				h.Registry.AddCustomPypi("shared.example.test", "/pypi/simple")

				h.Registry.AddNpm(NpmPackage{Name: "team-pkg", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("team-pkg", "1.0.0", Clean())

				h.Registry.AddPypi(PypiPackage{Name: "pylib", Versions: []PypiVersion{
					{Version: "1.0.0", PublishedAt: old(), FileURL: "https://shared.example.test/pypi/simple/pylib/pylib-1.0.0.tar.gz"},
				}})
				h.Analyzer.SetPypi("pylib", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.Requests = append(res.Requests, h.Npm().InstallFrom("https://shared.example.test/npm/team", "team-pkg", "1.0.0").Requests...)
				res.Requests = append(res.Requests, h.Pypi().InstallFrom("https://shared.example.test/pypi/simple", "pylib", "1.0.0").Requests...)
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("team-pkg", "1.0.0"))
				assert.True(t, h.Registry.Requested("shared.example.test", "/npm/team/team-pkg/-/team-pkg-1.0.0.tgz"))

				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("pylib", "1.0.0"))
				assert.True(t, h.Registry.Requested("shared.example.test", "/pypi/simple/pylib/pylib-1.0.0.tar.gz"))
			},
		},
		{
			Name:   "unknown path on configured custom host passes through without analysis",
			Config: customRegistry("company-npm", "npm", "https://packages.example.test/npm/team"),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm("packages.example.test", "/npm/team")
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://packages.example.test/health", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Empty(t, h.Analyzer.Calls())
				// A tunneled connection's TLS handshake fails against the mock's
				// self-signed cert, so Requested being true here proves the host
				// was MITM'd and forwarded upstream, not tunneled past.
				assert.True(t, h.Registry.Requested("packages.example.test", "/health"),
					"the unmatched path must be MITM'd and forwarded upstream, not tunneled")
			},
		},
		{
			// A dot-segment path resolves into a different tree upstream than
			// a literal base-path match suggests, so it must not be attributed
			// to the registry: it passes through without analysis.
			Name:   "dot-segment path on configured custom host passes through without analysis",
			Config: customRegistry("company-npm", "npm", "https://packages.example.test/npm/team"),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm("packages.example.test", "/npm/team")
				h.Analyzer.SetNpm("demo", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://packages.example.test/npm/team/../team/demo/-/demo-1.0.0.tgz", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.Empty(t, h.Analyzer.Calls(), "a dot-segment path must never reach analysis under a registry identity")
			},
		},
		{
			Name:   "analyzer NotFound allows a private package on a custom registry",
			Config: customRegistry("company-npm", "npm", "https://packages.example.test/npm/team"),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm("packages.example.test", "/npm/team")
				h.Registry.AddNpm(NpmPackage{Name: "private-pkg", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("private-pkg", "1.0.0", NotFound())
			},
			Exec: func(h *Harness) ExecResult {
				return h.Npm().InstallFrom("https://packages.example.test/npm/team", "private-pkg", "1.0.0")
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.False(t, res.Blocked())
				assert.True(t, h.Registry.Requested("packages.example.test", "/npm/team/private-pkg/-/private-pkg-1.0.0.tgz"))
			},
		},
	})
}

// TestProxyFlow_CustomRegistryTunneling asserts the tunneled-vs-MITM'd
// distinction via Registry.Requested. Whether an unmatched host is logged as
// a known audit host is unit-tested separately in audit_logger_test.go and
// proxy_flow_interceptors_test.go.
func TestProxyFlow_CustomRegistryTunneling(t *testing.T) {
	RunCases(t, []TestCase{
		{
			Name:   "subdomain of a custom registry host stays tunneled, not MITM'd",
			Config: customRegistry("company-npm", "npm", "https://packages.example.test/npm/team"),
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://cdn.packages.example.test/whatever.tgz", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Contains(t, h.DialedAddrs(), "cdn.packages.example.test:443",
					"the CONNECT tunnel must still route through the mock override for hermeticity")
				assert.False(t, h.Registry.Requested("cdn.packages.example.test", "/whatever.tgz"),
					"an unconfigured subdomain must never be MITM'd, so the request never reaches the registry")
				assert.Empty(t, h.Analyzer.Calls())
			},
		},
		{
			Name:   "https on a plain-http custom registry host stays tunneled",
			Config: customRegistry("company-npm", "npm", "http://plain.example.test/npm"),
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://plain.example.test/npm/demo", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Contains(t, h.DialedAddrs(), "plain.example.test:443")
				assert.False(t, h.Registry.Requested("plain.example.test", "/npm/demo"))
				assert.Empty(t, h.Analyzer.Calls())
			},
		},
		{
			// A custom endpoint scoped to https://host:8443 must MITM only
			// that port. The same host on :443 is tunneled, never decrypted.
			Name:   "custom endpoint MITM scope is limited to the configured port",
			Config: customRegistry("company-npm", "npm", "https://ports.example.test:8443/npm"),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm("ports.example.test", "/npm")
				h.Registry.AddNpm(NpmPackage{Name: "demo", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("demo", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://ports.example.test:8443/npm/demo/-/demo-1.0.0.tgz", nil))
				res.add(h.get("https://ports.example.test/npm/demo/-/demo-1.0.0.tgz", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("demo", "1.0.0"),
					"only the request on the configured :8443 may be analyzed")
				assert.Contains(t, h.DialedAddrs(), "ports.example.test:443",
					"the off-port request must stay a CONNECT tunnel, never decrypted")
				upstream := 0
				for _, req := range h.Registry.Requests() {
					if strings.Contains(req.Path, "demo") {
						upstream++
					}
				}
				assert.Equal(t, 1, upstream, "only the configured port's request may reach the registry")
			},
		},
		{
			Name:   "off-host artifact URL from metadata stays tunneled",
			Config: customRegistry("company-npm", "npm", "https://packages.example.test/npm/team"),
			Setup: func(h *Harness) {
				h.Registry.AddCustomNpm("packages.example.test", "/npm/team")
				h.Registry.AddNpm(NpmPackage{Name: "demo", DistTagLatest: "1.2.3", Versions: []NpmVersion{
					{Version: "1.2.3", PublishedAt: old(), TarballURL: "https://cdn.unconfigured.test/demo-1.2.3.tgz"},
				}})
			},
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				meta := h.Npm().FetchMetadataFrom("https://packages.example.test/npm/team", "demo")
				res.add(meta.Outcome)
				res.add(h.get("https://cdn.unconfigured.test/demo-1.2.3.tgz", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Contains(t, h.DialedAddrs(), "cdn.unconfigured.test:443",
					"discovery must never dynamically enroll a new MITM host; the off-host artifact stays tunneled")
				assert.False(t, h.Registry.Requested("cdn.unconfigured.test", "/demo-1.2.3.tgz"),
					"a MITM'd request would reach the registry; this must never happen for a discovered off-host URL")
				assert.Zero(t, h.Analyzer.AnalyzedCount("demo", "1.2.3"))
			},
		},
	})
}

// TestProxyFlow_BuiltInGoHostRefusesCustomEndpoint pins the fail-closed
// startup contract for the built-in Go hosts. The harness cannot start when the
// catalog rejects the config, so this drives the same config path the runner
// uses into the same factory the harness, the per-command flow, and the
// daemon all build their interceptors from.
func TestProxyFlow_BuiltInGoHostRefusesCustomEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
	}{
		{name: "go module proxy", endpoint: "https://proxy.golang.org/npm"},
		{name: "go checksum database", endpoint: "https://sum.golang.org/npm"},
		{name: "go checksum database with trailing DNS dot", endpoint: "https://sum.golang.org./npm"},
		{name: "subdomain of a go host", endpoint: "https://mirror.sum.golang.org/npm"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			applyConfig(t, customRegistry("company-npm", "npm", tt.endpoint))

			_, err := interceptors.NewInterceptorFactory(
				nil, interceptors.NewInMemoryAnalysisCache(), interceptors.NewAnalysisStatsCollector(),
				make(chan *interceptors.ConfirmationRequest, 1), interceptors.InterceptorContext{},
				config.Get().Config.Proxy.Registries,
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "is covered by a built-in registry")
		})
	}
}

// TestProxyFlow_GoChecksumDatabaseStaysTunneled pins the invariant the
// built-in host rejection protects. PMG never decrypts sum.golang.org.
func TestProxyFlow_GoChecksumDatabaseStaysTunneled(t *testing.T) {
	RunCases(t, []TestCase{
		{
			Name: "go checksum database is tunneled, not MITM'd",
			Exec: func(h *Harness) ExecResult {
				res := ExecResult{}
				res.add(h.get("https://sum.golang.org/lookup/example.com/demo@v1.0.0", nil))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Contains(t, h.DialedAddrs(), "sum.golang.org:443",
					"the CONNECT tunnel must still route through the mock override for hermeticity")
				assert.False(t, h.Registry.Requested("sum.golang.org", "/lookup/example.com/demo@v1.0.0"),
					"a MITM'd request would reach the registry. sum.golang.org must stay an opaque tunnel")
				assert.Empty(t, h.Analyzer.Calls())
			},
		},
	})
}

// npm sends absolute-form request targets with the http scheme inside the
// CONNECT tunnel. goproxy before v1.8.6 joined the tunnel host and the target
// into one URL that Go 1.26 rejects, and the client got EOF
// (elazarl/goproxy#792). These cases prove the interceptors see the real URL.
func TestProxyFlow_AbsoluteFormRequestInTunnel(t *testing.T) {
	RunCases(t, []TestCase{
		{
			Name: "clean tarball is analyzed and allowed",
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.getAbsoluteForm("registry.npmjs.org", "/left-pad/-/left-pad-1.0.0.tgz"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.Equal(t, http.StatusOK, res.Requests[0].StatusCode)
				assert.False(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("left-pad", "1.0.0"))
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "1.0.0"))
			},
		},
		{
			Name: "verified malware tarball is blocked",
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "evil", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.getAbsoluteForm("registry.npmjs.org", "/evil/-/evil-1.0.0.tgz"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.True(t, res.Blocked())
				assert.False(t, h.Registry.DownloadedTarball("evil", "1.0.0"))
			},
		},
	})
}
