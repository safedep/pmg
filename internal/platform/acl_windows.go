package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/errcodes"
	"golang.org/x/sys/windows"
)

// The trust checks for a Windows system install. The threat model includes
// a standard user before or after installation. Administrators and SYSTEM
// are trusted, standard users are not. Every PMG-written object carries the
// exact PMG security descriptor. ACL reads and writes use one handle that
// does not follow links, so what was checked is what is written.
//
// The PMG descriptor, in SDDL. Administrators own the object. SYSTEM and
// Administrators have full control, Users read and execute. P blocks
// inheritance, so an entry on a parent never reaches the object.
//
// Grammar and aliases: https://learn.microsoft.com/windows/win32/secauthz/security-descriptor-string-format
// BA Administrators, SY SYSTEM, BU Users, A allow, OICI object and container
// inherit, FA FILE_ALL_ACCESS. 0x1200a9 is FILE_GENERIC_READ |
// FILE_GENERIC_EXECUTE, the "Read & execute" that icacls prints as (RX):
// https://learn.microsoft.com/windows/win32/fileio/file-security-and-access-rights
const (
	protectedDirSDDL  = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	protectedFileSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
)

// writeRights let an account change, replace or remove an object, or, on a
// directory, remove or rename what is inside it. FILE_DELETE_CHILD is
// 0x40 in winnt.h, which x/sys does not carry:
// https://learn.microsoft.com/windows/win32/fileio/file-access-rights-constants
const writeRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	windows.FILE_WRITE_ATTRIBUTES | 0x40 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL

// descriptor is the PMG descriptor parsed once, with its DACL entries.
type descriptor struct {
	owner *windows.SID
	dacl  *windows.ACL
	aces  []*windows.ACCESS_ALLOWED_ACE
}

var (
	fileDescriptor = sync.OnceValues(func() (descriptor, error) { return parseDescriptor(protectedFileSDDL) })
	dirDescriptor  = sync.OnceValues(func() (descriptor, error) { return parseDescriptor(protectedDirSDDL) })
)

// object is an open handle to a file or directory, with the facts the
// checks need. Every check and every write goes through it, so what was
// checked is what is written.
type object struct {
	handle windows.Handle
	path   string
	isDir  bool
	isLink bool
}

// open opens path without following a link or a junction and refuses one.
// FILE_FLAG_OPEN_REPARSE_POINT opens the reparse point itself rather than
// its target, and FILE_FLAG_BACKUP_SEMANTICS lets a directory be opened:
// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew
func open(path string, access uint32) (*object, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", path, err)
	}
	handle, err := windows.CreateFile(name, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", path, err)
	}
	o, err := newObject(handle, path)
	if err != nil {
		return nil, err
	}
	if o.isLink {
		o.close()
		return nil, fmt.Errorf("%s is a link or a junction, which PMG does not follow in a system path", path)
	}
	return o, nil
}

// openAt opens name in the directory that dir holds open, or dir itself
// again when name is empty. The open goes through the handle, so a user
// who renames an entry of the path cannot send it to another object. It
// opens a link or a junction itself, not its target. Backup intent lets
// the backup privilege of the thread give the access whatever the DACL
// grants. NtCreateFile, unlike CreateFile, does not add the access that
// GetFileInformationByHandle needs:
// https://learn.microsoft.com/windows/win32/api/winternl/nf-winternl-ntcreatefile
func openAt(dir *object, name string, access uint32) (*object, error) {
	path := dir.path
	if name != "" {
		path = filepath.Join(dir.path, name)
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", path, err)
	}
	attributes := windows.OBJECT_ATTRIBUTES{RootDirectory: dir.handle, ObjectName: objectName}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, access|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, &attributes, &status, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", path, err)
	}
	return newObject(handle, path)
}

func newObject(handle windows.Handle, path string) (*object, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		windows.CloseHandle(handle)
		return nil, fmt.Errorf("failed to inspect %s: %w", path, err)
	}
	return &object{
		handle: handle,
		path:   path,
		isDir:  info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0,
		isLink: info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0,
	}, nil
}

func (o *object) close() { windows.CloseHandle(o.handle) }

func (o *object) security(what windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.GetSecurityInfo(o.handle, windows.SE_FILE_OBJECT, what)
	if err != nil {
		return nil, fmt.Errorf("failed to read the security descriptor of %s: %w", o.path, err)
	}
	return sd, nil
}

func (o *object) expected() (descriptor, error) {
	if o.isDir {
		return dirDescriptor()
	}
	return fileDescriptor()
}

// SetSecurityInfo needs an owner SID that the caller may assign.
// The elevation check avoids a partial security update.
func protect(path string) error {
	if !IsPrivileged() {
		return fmt.Errorf("cannot protect %s: the process is not elevated", path)
	}
	o, err := open(path, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER)
	if err != nil {
		return err
	}
	defer o.close()

	sd, err := o.security(windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if err := requireAdministrativeOwner(sd, path); err != nil {
		return fmt.Errorf("%w. Delete it and run the install again", err)
	}
	return o.applyDescriptor()
}

// moveAsideUntrustedDir renames a directory that an account other than
// Administrators and SYSTEM controls to <name>.untrusted-<UTC time> and
// returns the new path. Any user can create the vendor directory in
// ProgramData before the install, plant files in it, and keep a handle to
// it. The install creates a new directory in its place, so nothing that the
// user created or still holds open is trusted. The backup and restore
// privileges give the access when the DACL of the user gives Administrators
// none. The rename goes through the handle that the check used.
func moveAsideUntrustedDir(path string) (string, error) {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", fmt.Errorf("failed to inspect %s: %w", path, err)
	}
	var moved string
	err := withBackupAndRestorePrivileges(func() error {
		o, err := open(path, windows.READ_CONTROL)
		if err != nil {
			return err
		}
		defer o.close()
		if !o.isDir {
			return fmt.Errorf("%s is not a directory", path)
		}
		sd, err := o.security(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		if requireDirectoryControl(sd, path) == nil {
			return nil
		}
		name := filepath.Base(path) + ".untrusted-" + time.Now().UTC().Format("20060102T150405Z")
		if err := o.rename(name); err != nil {
			return usefulerror.NewUsefulError().
				WithCode(errcodes.PermissionDenied).
				WithHumanError(fmt.Sprintf("PMG cannot move %s aside. Another account controls it, and PMG does not use it", path)).
				WithHelp(fmt.Sprintf("Close the programs that use %s, or delete it, and run the install again", path)).
				Wrap(fmt.Errorf("failed to rename %s to %s: %w. Close the programs that use it, or delete it, and run the install again",
					path, name, err))
		}
		moved = filepath.Join(filepath.Dir(path), name)
		return nil
	})
	return moved, err
}

// requireDirectoryControl is the rule of requireSystemControlled plus: no
// inheritable allow entry gives another account a write right. Such an entry
// reaches the entries in the directory, and the PMG descriptor would remove
// it from them, so an entry that the account changed would pass the trust
// checks. CREATOR OWNER stands for the account that creates an entry, and
// only Administrators and SYSTEM can create one in such a directory.
func requireDirectoryControl(sd *windows.SECURITY_DESCRIPTOR, path string) error {
	if err := validateAdministrativeControl(sd, path); err != nil {
		return err
	}
	entries, err := daclEntries(sd)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, ace := range entries {
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
			continue
		}
		sid := aceSid(ace)
		if isAdministrativeSid(sid) || sid.IsWellKnown(windows.WinCreatorOwnerSid) || ace.Mask&writeRights == 0 {
			continue
		}
		return fmt.Errorf("%s lets %s write or delete the entries in it", path, accountName(sid))
	}
	return nil
}

// fileRenameInformation is FILE_RENAME_INFORMATION:
// https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information
type fileRenameInformation struct {
	ReplaceIfExists uint32
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

// rename gives the object that o holds open the new name in the same
// directory. It does not replace an entry of that name. It opens o again
// with DELETE, which fails while another handle to the object does not
// share delete.
func (o *object) rename(name string) error {
	target, err := openAt(o, "", windows.DELETE)
	if err != nil {
		return err
	}
	defer target.close()
	newName, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	newName = newName[:len(newName)-1]
	var info fileRenameInformation
	size := int(unsafe.Offsetof(info.FileName)) + 2*len(newName)
	buffer := make([]byte, int(unsafe.Sizeof(info))+2*len(newName))
	request := (*fileRenameInformation)(unsafe.Pointer(&buffer[0]))
	request.FileNameLength = uint32(2 * len(newName))
	copy(unsafe.Slice(&request.FileName[0], len(newName)), newName)
	var status windows.IO_STATUS_BLOCK
	return windows.NtSetInformationFile(target.handle, &status, &buffer[0], uint32(size), windows.FileRenameInformation)
}

// createProtectedDir creates path with the PMG directory descriptor, so the
// directory never carries the entries that ProgramData hands out.
func createProtectedDir(path string) error {
	sd, err := windows.SecurityDescriptorFromString(protectedDirSDDL)
	if err != nil {
		return fmt.Errorf("failed to build the PMG descriptor: %w", err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("failed to create directory %s: %w", path, err)
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: sd}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	if err := windows.CreateDirectory(name, &attributes); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", path, err)
	}
	return nil
}

func (o *object) applyDescriptor() error {
	want, err := o.expected()
	if err != nil {
		return err
	}
	err = windows.SetSecurityInfo(o.handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		want.owner, nil, want.dacl, nil)
	if err != nil {
		return fmt.Errorf("failed to protect %s: %w", o.path, err)
	}
	return nil
}

// withBackupAndRestorePrivileges runs fn on one OS thread whose token has
// SeBackupPrivilege and SeRestorePrivilege enabled. With
// FILE_FLAG_BACKUP_SEMANTICS, the two privileges give READ_CONTROL,
// WRITE_DAC and WRITE_OWNER whatever the DACL grants:
// https://learn.microsoft.com/windows/win32/secauthz/privilege-constants
// The privileges apply to an impersonation token of a thread that only a
// new goroutine uses. The caller never runs on that thread, also when the
// impersonation does not end.
func withBackupAndRestorePrivileges(fn func() error) error {
	result := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		result <- impersonateWithBackupAndRestore(fn)
	}()
	return <-result
}

// impersonateWithBackupAndRestore runs on a locked thread. It unlocks the
// thread only when the impersonation ended. Otherwise the goroutine exits
// with the thread locked, and Go ends the thread.
func impersonateWithBackupAndRestore(fn func() error) (err error) {
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("failed to impersonate the process token: %w", err)
	}
	defer func() {
		if revertErr := windows.RevertToSelf(); revertErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to end the impersonation of the process token: %w", revertErr))
			return
		}
		runtime.UnlockOSThread()
	}()

	var token windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES, true, &token); err != nil {
		return fmt.Errorf("failed to open the thread token: %w", err)
	}
	defer token.Close()
	for _, name := range []string{"SeBackupPrivilege", "SeRestorePrivilege"} {
		if err := enablePrivilege(token, name); err != nil {
			return err
		}
	}
	return fn()
}

// AdjustTokenPrivileges also succeeds when the token does not hold the
// privilege. open then fails with access denied, which names the path.
func enablePrivilege(token windows.Token, name string) error {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return fmt.Errorf("failed to enable %s: %w", name, err)
	}
	privileges := windows.Tokenprivileges{PrivilegeCount: 1}
	privileges.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if err := windows.LookupPrivilegeValue(nil, namePtr, &privileges.Privileges[0].Luid); err != nil {
		return fmt.Errorf("failed to look up %s: %w", name, err)
	}
	if err := windows.AdjustTokenPrivileges(token, false, &privileges, 0, nil, nil); err != nil {
		return fmt.Errorf("failed to enable %s: %w", name, err)
	}
	return nil
}

func requireProtected(path string) error {
	o, err := open(path, windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer o.close()

	sd, err := o.security(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	want, err := o.expected()
	if err != nil {
		return err
	}
	if err := compare(sd, want); err != nil {
		return fmt.Errorf("%s does not carry the PMG security descriptor: %w", path, err)
	}
	return nil
}

// An administrator or MDM can create a managed configuration with inherited entries.
// This check accepts that file when only trusted principals control it.
func requireSystemControlled(path string) error {
	o, err := open(path, windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer o.close()

	sd, err := o.security(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	return validateAdministrativeControl(sd, path)
}

// A missing path has no handle to inspect before its creation.
func requireNotReparsePoint(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to inspect %s: %w", path, err)
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("%s is a link or a junction, which PMG does not follow in a system path", path)
	}
	return nil
}

func requireTrustedSystemFile(path string) error {
	o, err := open(path, windows.READ_CONTROL)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	defer o.close()
	if o.isDir {
		return fmt.Errorf("%s is not a regular file", path)
	}
	sd, err := o.security(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	want, err := fileDescriptor()
	if err != nil {
		return err
	}
	if err := compare(sd, want); err != nil {
		return fmt.Errorf("%s does not carry the PMG security descriptor: %w", path, err)
	}
	return nil
}

func parseDescriptor(sddl string) (descriptor, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return descriptor{}, fmt.Errorf("failed to build the PMG descriptor: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return descriptor{}, fmt.Errorf("failed to read the owner of the PMG descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return descriptor{}, fmt.Errorf("failed to read the DACL of the PMG descriptor: %w", err)
	}
	entries, err := aces(dacl)
	if err != nil {
		return descriptor{}, fmt.Errorf("failed to read the PMG descriptor: %w", err)
	}
	return descriptor{owner: owner, dacl: dacl, aces: entries}, nil
}

func requireAdministrativeOwner(sd *windows.SECURITY_DESCRIPTOR, path string) error {
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("failed to read the owner of %s: %w", path, err)
	}
	if owner == nil {
		return fmt.Errorf("%s has no owner", path)
	}
	if !isAdministrativeSid(owner) {
		return fmt.Errorf("%s is owned by %s, not by Administrators or SYSTEM", path, accountName(owner))
	}
	return nil
}

// validateAdministrativeControl is the owner rule plus requireNoOtherWriter.
func validateAdministrativeControl(sd *windows.SECURITY_DESCRIPTOR, path string) error {
	if err := requireAdministrativeOwner(sd, path); err != nil {
		return err
	}
	return requireNoOtherWriter(sd, path)
}

// requireNoOtherWriter refuses an allow entry that applies to the object and
// gives a principal outside Administrators and SYSTEM a write or delete
// right. Deny entries only take rights away and are skipped. An entry of a
// type this code does not evaluate fails.
func requireNoOtherWriter(sd *windows.SECURITY_DESCRIPTOR, path string) error {
	entries, err := daclEntries(sd)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, ace := range entries {
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := aceSid(ace)
		if isAdministrativeSid(sid) || ace.Mask&writeRights == 0 {
			continue
		}
		return fmt.Errorf("%s lets %s write or delete it", path, accountName(sid))
	}
	return nil
}

// compare checks owner, the DACL, the protected control bit, and the DACL
// entries as a set. Every entry PMG writes is an allow entry, so order
// carries no meaning for access, and Explorer rewrites the order when an
// administrator opens the security tab.
func compare(got *windows.SECURITY_DESCRIPTOR, want descriptor) error {
	owner, _, err := got.Owner()
	if err != nil {
		return fmt.Errorf("failed to read its owner: %w", err)
	}
	if owner == nil {
		return errors.New("it has no owner")
	}
	if !owner.Equals(want.owner) {
		return fmt.Errorf("the owner is %s, not Administrators", owner)
	}

	entries, err := daclEntries(got)
	if err != nil {
		return err
	}

	control, _, err := got.Control()
	if err != nil {
		return fmt.Errorf("failed to read its control flags: %w", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("its DACL inherits from the parent")
	}

	if len(entries) != len(want.aces) {
		return fmt.Errorf("its DACL has %d entries, not %d", len(entries), len(want.aces))
	}
	matched := make([]bool, len(entries))
	for i, wanted := range want.aces {
		if !matchAce(entries, matched, wanted) {
			return fmt.Errorf("DACL entry %d of the PMG descriptor is missing or changed", i+1)
		}
	}
	return nil
}

// matchAce marks and reports the first unmatched entry equal to wanted.
func matchAce(entries []*windows.ACCESS_ALLOWED_ACE, matched []bool, wanted *windows.ACCESS_ALLOWED_ACE) bool {
	for i, entry := range entries {
		if !matched[i] && sameAce(entry, wanted) {
			matched[i] = true
			return true
		}
	}
	return false
}

// daclEntries returns the DACL entries. A missing DACL grants everyone full
// access and fails. An entry of a type this code does not evaluate, such as
// a callback or conditional entry, fails, because a check that skips
// entries is no check. Types: https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-ace_header
func daclEntries(sd *windows.SECURITY_DESCRIPTOR) ([]*windows.ACCESS_ALLOWED_ACE, error) {
	dacl, _, err := sd.DACL()
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return nil, fmt.Errorf("failed to read its DACL: %w", err)
	}
	if dacl == nil {
		return nil, errors.New("it has no DACL, which grants every user full access")
	}
	entries, err := aces(dacl)
	if err != nil {
		return nil, err
	}
	for _, ace := range entries {
		if t := ace.Header.AceType; t != windows.ACCESS_ALLOWED_ACE_TYPE && t != windows.ACCESS_DENIED_ACE_TYPE {
			return nil, fmt.Errorf("its DACL carries an entry of type %d, which PMG does not evaluate", t)
		}
	}
	return entries, nil
}

func aces(dacl *windows.ACL) ([]*windows.ACCESS_ALLOWED_ACE, error) {
	out := make([]*windows.ACCESS_ALLOWED_ACE, 0, dacl.AceCount)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return nil, fmt.Errorf("failed to read DACL entry %d: %w", i+1, err)
		}
		out = append(out, ace)
	}
	return out, nil
}

// sameAce compares type, flags, mask and SID. Every entry PMG writes is an
// allow entry, so the SID sits at SidStart for both sides:
// https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-access_allowed_ace
func sameAce(a, b *windows.ACCESS_ALLOWED_ACE) bool {
	if a.Header.AceType != b.Header.AceType || a.Header.AceFlags != b.Header.AceFlags || a.Mask != b.Mask {
		return false
	}
	if a.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return false
	}
	return aceSid(a).Equals(aceSid(b))
}

// Allow and deny entries share one layout, and the SID follows the header.
func aceSid(ace *windows.ACCESS_ALLOWED_ACE) *windows.SID {
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart))
}

func isAdministrativeSid(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalSystemSid)
}

func accountName(sid *windows.SID) string {
	account, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return sid.String()
	}
	if domain == "" {
		return account
	}
	return domain + `\` + account
}
