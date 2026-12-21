//go:build windows

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/platform"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// protectTestRoot gives root the descriptor of a system directory, so that
// root passes the check of the folder above the vendor directory.
func protectTestRoot(t *testing.T, root string) {
	t.Helper()
	require.NoError(t, platform.ProtectSystemPath(root, 0o755))
}

func useGlobalConfigDir(t *testing.T) string {
	t.Helper()
	return pointGlobalConfigAt(t, filepath.Join(t.TempDir(), "safedep", "pmg"))
}

// useInstallConfigDir points the managed config at a directory that the
// install can create and write.
func useInstallConfigDir(t *testing.T) string {
	t.Helper()
	return pointGlobalConfigAt(t, systemConfigDirForTest(t))
}

func pointGlobalConfigAt(t *testing.T, dir string) string {
	t.Helper()
	globalConfigDirOverride = dir
	t.Cleanup(func() { globalConfigDirOverride = "" })
	return dir
}

// A junction in place of the managed directory would send the writes to a
// target of the user's choosing. The install moves the junction aside
// without following it, and writes the file in a new directory.
func TestWriteSystemTemplateConfigMovesAsideAJunction(t *testing.T) {
	dir := useInstallConfigDir(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.MkdirAll(target, 0o755))
	require.NoError(t, os.Mkdir(filepath.Dir(dir), 0o755))
	require.NoError(t, platform.ProtectSystemPath(filepath.Dir(dir), 0o755))
	require.NoError(t, exec.Command("cmd", "/c", "mklink", "/J", dir, target).Run())

	require.NoError(t, WriteSystemTemplateConfig())
	assert.NoFileExists(t, filepath.Join(target, "config.yml"))
	assert.NoError(t, platform.RequireNotReparsePoint(dir))
	assert.FileExists(t, filepath.Join(dir, "config.yml"))
}

// A config that a standard user can change must not seed the machine policy.
// The install refuses to merge it and leaves it in place.
func TestWriteSystemTemplateConfigRejectsAnUntrustedExistingFile(t *testing.T) {
	dir := useInstallConfigDir(t)
	for _, p := range []string{filepath.Dir(dir), dir} {
		require.NoError(t, os.Mkdir(p, 0o755))
		require.NoError(t, platform.ProtectSystemPath(p, 0o755))
	}
	path := filepath.Join(dir, "config.yml")
	require.NoError(t, os.WriteFile(path, []byte("paranoid: false\n"), 0o644))
	applySDDL(t, path, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;FW;;;BU)")

	err := WriteSystemTemplateConfig()
	require.Error(t, err)
	usefulErr, ok := usefulerror.AsUsefulError(err)
	require.True(t, ok)
	assert.Equal(t, errcodes.PermissionDenied, usefulErr.Code())
	assert.Contains(t, usefulErr.HumanError(), path)
	assert.Contains(t, usefulErr.Help(), "Inspect the file, delete it, and run the install again")
	assert.Contains(t, err.Error(), "change or delete it")

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "paranoid: false\n", string(content), "the file is left as evidence")
}

// The runtime obeys the managed config only when Administrators or SYSTEM
// own it and nobody else may write it. A file the install protected
// governs. The same file with a write grant for Users is ignored. A junction
// at the path is not a regular file and never governs.
func TestResolveConfigFileTrustsAdministrativeControl(t *testing.T) {
	if !platform.IsPrivileged() {
		t.Skip("a file with an administrative owner needs an elevated process")
	}
	dir := useGlobalConfigDir(t)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	path := filepath.Join(dir, "config.yml")
	require.NoError(t, os.WriteFile(path, []byte("paranoid: true\n"), 0o644))
	for _, p := range []string{filepath.Dir(dir), dir, path} {
		require.NoError(t, platform.ProtectSystemPath(p, 0o755))
	}

	got, err := managedConfigFile()
	require.NoError(t, err)
	assert.Equal(t, path, got)

	loosened, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;FW;;;BU)")
	require.NoError(t, err)
	owner, _, err := loosened.Owner()
	require.NoError(t, err)
	dacl, _, err := loosened.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil))
	got, err = managedConfigFile()
	assert.Error(t, err, "a managed config Users may write is ignored")
	assert.Empty(t, got)

	require.NoError(t, os.Remove(path))
	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.MkdirAll(target, 0o755))
	require.NoError(t, exec.Command("cmd", "/c", "mklink", "/J", path, target).Run())

	got, err = managedConfigFile()
	assert.Error(t, err, "a junction at the managed path is ignored")
	assert.Empty(t, got)
}

// The runtime trusts the file only with both directories above it under
// administrative control. A parent a standard user may write into is a
// parent whose entries they can swap.
func TestResolveConfigFileRequiresControlledParents(t *testing.T) {
	if !platform.IsPrivileged() {
		t.Skip("a protected directory needs an elevated process")
	}
	dir := useGlobalConfigDir(t)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	path := filepath.Join(dir, "config.yml")
	require.NoError(t, os.WriteFile(path, []byte("paranoid: true\n"), 0o644))
	for _, p := range []string{filepath.Dir(dir), dir, path} {
		require.NoError(t, platform.ProtectSystemPath(p, 0o755))
	}
	got, err := managedConfigFile()
	require.NoError(t, err)
	require.Equal(t, path, got)

	applySDDL(t, filepath.Dir(dir), "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)")
	got, err = managedConfigFile()
	assert.Error(t, err, "a managed config under a directory Users may write is ignored")
	assert.Empty(t, got)
}

// Removal by name would follow a junction planted in place of the product
// directory and delete a file of the planter's choosing. Removal refuses.
func TestRemoveSystemConfigFileRefusesAJunctionParent(t *testing.T) {
	dir := useGlobalConfigDir(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.MkdirAll(target, 0o755))
	victim := filepath.Join(target, "config.yml")
	require.NoError(t, os.WriteFile(victim, []byte("theirs\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Dir(dir), 0o755))
	require.NoError(t, exec.Command("cmd", "/c", "mklink", "/J", dir, target).Run())

	err := RemoveSystemConfigFile()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to remove")
	assert.FileExists(t, victim, "the junction target was not touched")
}

func applySDDL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)
	owner, _, err := sd.Owner()
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil))
}

// The elevated path. A fresh install protects the vendor directory, the
// product directory and the file it writes. A second run merges the file,
// because only the system account controls it. A file that Users may write
// after that is rejected.
func TestWriteSystemTemplateConfigProtectsWhatItWrites(t *testing.T) {
	dir := useInstallConfigDir(t)
	path := filepath.Join(dir, "config.yml")

	require.NoError(t, WriteSystemTemplateConfig())
	assert.NoError(t, platform.RequireProtected(filepath.Dir(dir)))
	assert.NoError(t, platform.RequireProtected(dir))
	assert.NoError(t, platform.RequireProtected(path))

	require.NoError(t, WriteSystemTemplateConfig())
	assert.NoError(t, platform.RequireProtected(path))

	drifted, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;FW;;;BU)")
	require.NoError(t, err)
	owner, _, err := drifted.Owner()
	require.NoError(t, err)
	dacl, _, err := drifted.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil))

	err = WriteSystemTemplateConfig()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "change or delete it")
}
