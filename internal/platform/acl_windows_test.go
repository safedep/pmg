package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/errcodes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// compare runs on descriptors built from SDDL, so every case runs without
// elevation. BA is Administrators, SY is SYSTEM, BU is Users, WD is
// Everyone. FA is full access, FW write, 0x1200a9 read and execute. A is
// allow, D is deny. P marks a protected DACL, OICI object and container
// inherit.
func TestCompare(t *testing.T) {
	tests := []struct {
		name    string
		sddl    string
		isDir   bool
		wantErr string
	}{
		{name: "the PMG file descriptor", sddl: protectedFileSDDL},
		{name: "the PMG directory descriptor", sddl: protectedDirSDDL, isDir: true},
		{name: "a different owner", sddl: "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", wantErr: "the owner is S-1-5-18, not Administrators"},
		{name: "no owner", sddl: "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", wantErr: "it has no owner"},
		{name: "an inheriting DACL", sddl: "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", wantErr: "inherits from the parent"},
		{name: "no DACL", sddl: "O:BA", wantErr: "has no DACL"},
		{name: "an extra write entry", sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;FW;;;WD)", wantErr: "has 4 entries, not 3"},
		{name: "a missing Users entry", sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", wantErr: "has 2 entries, not 3"},
		{name: "Users may write instead of read", sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;BU)", wantErr: "DACL entry 3 of the PMG descriptor is missing or changed"},
		{name: "a different order is the same set", sddl: "O:BAD:P(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;FA;;;SY)"},
		{name: "a deny entry in place of an allow", sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(D;;0x1200a9;;;BU)", wantErr: "DACL entry 3 of the PMG descriptor is missing or changed"},
		{name: "one entry twice in place of another", sddl: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;SY)(A;;0x1200a9;;;BU)", wantErr: "DACL entry 2 of the PMG descriptor is missing or changed"},
		{name: "file flags on a directory", sddl: protectedFileSDDL, isDir: true, wantErr: "DACL entry 1 of the PMG descriptor is missing or changed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := windows.SecurityDescriptorFromString(tt.sddl)
			require.NoError(t, err)
			want, err := fileDescriptor()
			if tt.isDir {
				want, err = dirDescriptor()
			}
			require.NoError(t, err)

			err = compare(got, want)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// The runtime trusts the managed config on its owner alone, so the owner
// rule is checked on descriptors built from SDDL.
func TestValidateAdministrativeControl(t *testing.T) {
	tests := []struct {
		name    string
		sddl    string
		wantErr string
	}{
		{name: "Administrators own, Users read and execute", sddl: "O:BAD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)"},
		{name: "SYSTEM owns, inherited entries as an MDM copy has", sddl: "O:SYD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)"},
		{name: "a deny entry takes nothing away from the rule", sddl: "O:BAD:(D;;FW;;;BU)(A;;FA;;;BA)"},
		{name: "an inherit-only entry does not apply to the file", sddl: "O:BAD:(A;;FA;;;BA)(A;OICIIO;FW;;;BU)"},
		{name: "Users own", sddl: "O:BUD:(A;;FA;;;BA)", wantErr: "owned by BUILTIN\\Users, not by Administrators or SYSTEM"},
		{name: "a domain account owns", sddl: "O:S-1-5-21-1-2-3-1001D:(A;;FA;;;BA)", wantErr: "not by Administrators or SYSTEM"},
		{name: "no owner", sddl: "D:(A;;FA;;;BA)", wantErr: "has no owner"},
		{name: "Users may write", sddl: "O:BAD:(A;;FA;;;BA)(A;;FW;;;BU)", wantErr: "lets BUILTIN\\Users write or delete it"},
		{name: "Everyone may delete", sddl: "O:BAD:(A;;FA;;;BA)(A;;SD;;;WD)", wantErr: "lets Everyone write or delete it"},
		{name: "a domain group may change the DACL", sddl: "O:BAD:(A;;FA;;;BA)(A;;WD;;;S-1-5-21-1-2-3-1105)", wantErr: "write or delete it"},
		{name: "no DACL", sddl: "O:BA", wantErr: "has no DACL"},
		{name: "an entry PMG does not evaluate", sddl: `O:BAD:(A;;FA;;;BA)(XA;;FW;;;BU;(Member_of {SID(BA)}))`, wantErr: "does not evaluate"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tt.sddl)
			require.NoError(t, err)

			err = validateAdministrativeControl(sd, `C:\ProgramData\safedep\pmg\config.yml`)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestRequireNotReparsePoint(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	require.NoError(t, os.Mkdir(target, 0o755))

	assert.NoError(t, RequireNotReparsePoint(target))
	assert.NoError(t, RequireNotReparsePoint(filepath.Join(dir, "missing")))

	// A junction needs no privilege, unlike a symbolic link.
	link := filepath.Join(dir, "link")
	require.NoError(t, exec.Command("cmd", "/c", "mklink", "/J", link, target).Run())
	assert.ErrorContains(t, RequireNotReparsePoint(link), "link or a junction")
	assert.ErrorContains(t, RequireProtected(link), "link or a junction")
	assert.ErrorContains(t, RequireSystemControlled(link), "link or a junction")
}

// A file the test created carries the temp directory's inherited descriptor,
// which is what a file a standard user dropped in looks like.
func TestRequireTrustedExistingRejectsWhatPMGDidNotWrite(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yml")
	assert.NoError(t, RequireTrustedSystemFile(file), "a missing file passes")

	require.NoError(t, os.WriteFile(file, []byte("paranoid: false\n"), 0o644))
	assert.ErrorContains(t, RequireTrustedSystemFile(file), "does not carry the PMG security descriptor")

	assert.ErrorContains(t, RequireTrustedSystemFile(dir), "not a regular file")
}

func TestProtectRefusesWithoutElevation(t *testing.T) {
	if IsPrivileged() {
		t.Skip("the process is elevated")
	}
	file := filepath.Join(t.TempDir(), "npm.cmd")
	require.NoError(t, os.WriteFile(file, nil, 0o755))
	assert.ErrorContains(t, ProtectSystemPath(file, 0o755), "not elevated")
}

// The round trip through Windows: Protect writes the descriptor,
// RequireProtected reads it back and finds it exact, for a directory and a
// file. Then a drift is applied and repaired. Setting the owner needs
// elevation, which the CI runner has.
func TestProtectRoundTripAndRepair(t *testing.T) {
	if !IsPrivileged() {
		t.Skip("needs an elevated process")
	}
	dir := filepath.Join(t.TempDir(), "pmg")
	require.NoError(t, os.Mkdir(dir, 0o755))
	file := filepath.Join(dir, "npm.cmd")
	require.NoError(t, os.WriteFile(file, []byte("@echo off\r\n"), 0o755))
	require.Error(t, RequireProtected(dir))
	require.Error(t, RequireProtected(file))

	require.NoError(t, ProtectSystemPath(dir, 0o755))
	require.NoError(t, ProtectSystemPath(file, 0o755))
	assert.NoError(t, RequireProtected(dir))
	assert.NoError(t, RequireProtected(file))
	assert.NoError(t, RequireTrustedSystemFile(file))

	applySDDL(t, file, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;FW;;;BU)")
	assert.ErrorContains(t, RequireProtected(file), "has 4 entries, not 3")

	require.NoError(t, ProtectSystemPath(file, 0o755))
	assert.NoError(t, RequireProtected(file))
}

// Any user can create %ProgramData%\safedep before the install, take the
// access of Administrators away, plant an endpoint id file in it, and keep a
// handle to it. The install must move that folder aside with all that is in
// it and create a new one, so nothing that the user created or holds open is
// trusted. A folder that only Administrators and SYSTEM control stays, and
// the managed directory in it must be one that an administrator created.
func TestPrepareSystemDirMovesAsideAVendorDirectoryOfAnotherAccount(t *testing.T) {
	if !IsPrivileged() {
		t.Skip("needs an elevated process")
	}

	t.Run("a vendor directory that a user owns and closed to Administrators", func(t *testing.T) {
		vendor := filepath.Join(t.TempDir(), "safedep")
		require.NoError(t, os.Mkdir(vendor, 0o755))
		planted := filepath.Join(vendor, "endpoint-id")
		require.NoError(t, os.WriteFile(planted, []byte("planted\r\n"), 0o644))
		applySDDL(t, planted, "O:BUD:P(A;;FA;;;BU)(A;;0x1200a9;;;BA)")
		applySDDL(t, vendor, "O:BUD:P(A;OICI;FA;;;BU)")
		vendorSD, plantedSD := securityDescriptor(t, vendor), securityDescriptor(t, planted)

		dir := filepath.Join(vendor, "pmg")
		moved, err := PrepareSystemDir(dir)

		require.NoError(t, err)
		assert.Regexp(t, `\\safedep\.untrusted-\d{8}T\d{6}Z$`, moved)
		assert.Equal(t, filepath.Dir(vendor), filepath.Dir(moved))
		assert.Equal(t, vendorSD, securityDescriptor(t, moved), "the moved folder keeps the owner and the DACL of the user")
		assert.Equal(t, plantedSD, securityDescriptor(t, filepath.Join(moved, "endpoint-id")))
		assert.NoError(t, RequireProtected(vendor))
		assert.NoError(t, RequireProtected(dir))
		entries, err := os.ReadDir(vendor)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		assert.Equal(t, "pmg", entries[0].Name(), "the new vendor folder holds only what the install creates")
	})

	t.Run("a vendor directory that an administrator protected stays", func(t *testing.T) {
		vendor := filepath.Join(t.TempDir(), "safedep")
		require.NoError(t, os.Mkdir(vendor, 0o755))
		require.NoError(t, ProtectSystemPath(vendor, 0o755))
		kept := filepath.Join(vendor, "cloud.yml")
		require.NoError(t, os.WriteFile(kept, []byte("kept\r\n"), 0o644))

		moved, err := PrepareSystemDir(filepath.Join(vendor, "pmg"))

		require.NoError(t, err)
		assert.Empty(t, moved)
		assert.FileExists(t, kept)
	})

	t.Run("a managed directory that a user owns", func(t *testing.T) {
		vendor := filepath.Join(t.TempDir(), "safedep")
		require.NoError(t, os.Mkdir(vendor, 0o755))
		require.NoError(t, ProtectSystemPath(vendor, 0o755))
		dir := filepath.Join(vendor, "pmg")
		require.NoError(t, os.Mkdir(dir, 0o755))
		applySDDL(t, dir, "O:BUD:P(A;OICI;FA;;;BU)(A;OICI;FA;;;BA)")

		_, err := PrepareSystemDir(dir)

		assert.ErrorContains(t, err, "owned by BUILTIN\\Users, not by Administrators or SYSTEM")
	})

	t.Run("a file at the managed directory path", func(t *testing.T) {
		vendor := filepath.Join(t.TempDir(), "safedep")
		require.NoError(t, os.Mkdir(vendor, 0o755))
		require.NoError(t, ProtectSystemPath(vendor, 0o755))
		dir := filepath.Join(vendor, "pmg")
		require.NoError(t, os.WriteFile(dir, []byte("not a directory\r\n"), 0o644))
		require.NoError(t, ProtectSystemPath(dir, 0o644))

		_, err := PrepareSystemDir(dir)

		assert.ErrorContains(t, err, "is not a directory")
	})

	t.Run("a junction at the vendor path", func(t *testing.T) {
		parent := t.TempDir()
		target := filepath.Join(parent, "target")
		require.NoError(t, os.Mkdir(target, 0o755))
		vendor := filepath.Join(parent, "safedep")
		require.NoError(t, exec.Command("cmd", "/c", "mklink", "/J", vendor, target).Run())

		_, err := PrepareSystemDir(filepath.Join(vendor, "pmg"))

		assert.ErrorContains(t, err, "link or a junction")
		assert.Equal(t, []string{"safedep", "target"}, dirNames(t, parent), "nothing is moved aside")
		assert.Empty(t, dirNames(t, target))
	})

	t.Run("a handle that does not share delete", func(t *testing.T) {
		parent := t.TempDir()
		vendor := filepath.Join(parent, "safedep")
		require.NoError(t, os.Mkdir(vendor, 0o755))
		applySDDL(t, vendor, "O:BUD:P(A;OICI;FA;;;BU)(A;OICI;FA;;;BA)")
		before := securityDescriptor(t, vendor)
		name, err := windows.UTF16PtrFromString(vendor)
		require.NoError(t, err)
		handle, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		require.NoError(t, err)
		defer func() { assert.NoError(t, windows.CloseHandle(handle)) }()

		_, err = PrepareSystemDir(filepath.Join(vendor, "pmg"))

		require.Error(t, err)
		usefulErr, ok := usefulerror.AsUsefulError(err)
		require.True(t, ok)
		assert.Equal(t, errcodes.PermissionDenied, usefulErr.Code())
		assert.Contains(t, usefulErr.HumanError(), vendor)
		assert.Contains(t, err.Error(), "Close the programs that use it, or delete it, and run the install again",
			"pmg setup install prints the error text and not the help")
		assert.Equal(t, []string{"safedep"}, dirNames(t, parent), "nothing is moved aside")
		assert.Equal(t, before, securityDescriptor(t, vendor))
		assert.Empty(t, dirNames(t, vendor))
	})
}

// An administrator can give Users an entry that applies only to the entries
// in a folder. The folder itself then passes the owner and write rule, but
// the PMG descriptor would remove that entry from a file that Users could
// change, so the folder must count as one that another account controls.
func TestRequireDirectoryControl(t *testing.T) {
	tests := []struct {
		name    string
		sddl    string
		wantErr string
	}{
		{name: "the PMG directory descriptor", sddl: protectedDirSDDL},
		{name: "CREATOR OWNER for new entries", sddl: "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;CO)"},
		{name: "Users may write the entries in it", sddl: "O:BAD:P(A;OICI;FA;;;BA)(A;OICIIO;FW;;;BU)", wantErr: "lets BUILTIN\\Users write or delete the entries in it"},
		{name: "Users may write it", sddl: "O:BAD:P(A;OICI;FA;;;BA)(A;CI;FW;;;BU)", wantErr: "lets BUILTIN\\Users write or delete it"},
		{name: "Users own it", sddl: "O:BUD:P(A;OICI;FA;;;BA)", wantErr: "owned by BUILTIN\\Users"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tt.sddl)
			require.NoError(t, err)

			err = requireDirectoryControl(sd, `C:\ProgramData\safedep`)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func securityDescriptor(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	return sd.String()
}

// applySDDL runs with the restore privilege, so the SDDL can name any owner.
func applySDDL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)
	owner, _, err := sd.Owner()
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, withBackupAndRestorePrivileges(func() error {
		return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			owner, nil, dacl, nil)
	}))
}
