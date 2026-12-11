package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func protectSystemPath(path string, _ os.FileMode) error { return protect(path) }

// ProgramData permits a standard user to create a directory. PMG therefore
// moves aside a vendor directory that another account controls, with all
// that is in it, and creates a new one before it creates anything inside.
// The managed directory of PMG must be one that PMG or an administrator
// created.
func prepareSystemDir(dir string) (string, error) {
	if !IsPrivileged() {
		return "", fmt.Errorf("cannot protect %s: the process is not elevated", dir)
	}
	vendor := filepath.Dir(dir)
	if err := requireNotReparsePoint(vendor); err != nil {
		return "", err
	}
	moved, err := moveAsideUntrustedDir(vendor)
	if err != nil {
		return "", err
	}
	if err := makeSystemDir(vendor); err != nil {
		return moved, err
	}
	return moved, makeSystemDir(dir)
}

// makeSystemDir checks a path before it creates it, and creates it with the
// PMG descriptor. protect then refuses an existing directory that another
// account owns, and sets the descriptor on one of an administrator.
func makeSystemDir(dir string) error {
	if err := requireNotReparsePoint(dir); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := createProtectedDir(dir); err != nil {
			return err
		}
	case err != nil:
		return fmt.Errorf("failed to inspect %s: %w", dir, err)
	case !info.IsDir():
		return fmt.Errorf("%s is not a directory", dir)
	}
	return protect(dir)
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
