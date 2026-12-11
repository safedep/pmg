package platform

import (
	"fmt"
	"os"
	"path/filepath"
)

func protectSystemPath(path string, _ os.FileMode) error { return protect(path) }

// ProgramData permits a standard user to create a directory. PMG therefore
// takes over the vendor directory, whoever created it, before it creates
// anything inside. The managed directory of PMG must be one that PMG or an
// administrator created.
func prepareSystemDir(dir string) error {
	if err := makeSystemDir(filepath.Dir(dir), reclaim); err != nil {
		return err
	}
	return makeSystemDir(dir, protect)
}

// makeSystemDir checks a path before it creates it, because MkdirAll
// follows a link or a junction. A user can close a vendor directory to
// Administrators, so the managed directory is checked only after the vendor
// directory is secure.
func makeSystemDir(dir string, secure func(string) error) error {
	if err := requireNotReparsePoint(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}
	return secure(dir)
}

// os.Remove deletes by name and can follow a junction in a parent path.
// The parent checks prevent a user from redirecting the deletion.
func removeSystemFile(path string) error {
	dir := filepath.Dir(path)
	for _, d := range []string{filepath.Dir(dir), dir} {
		if _, err := os.Lstat(d); os.IsNotExist(err) {
			return nil
		}
		if err := requireSystemControlled(d); err != nil {
			return fmt.Errorf("refusing to remove %s: %w", path, err)
		}
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove %s: %w", path, err)
	}
	return nil
}

// The ACL check of requireSystemControlled already refuses a directory in
// which a standard user can create an entry.
func requireExclusiveSystemDir(string) error { return nil }
