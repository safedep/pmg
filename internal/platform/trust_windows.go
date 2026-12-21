package platform

import (
	"fmt"
	"os"
	"path/filepath"
)

// RequireProtected checks that path exists and carries the exact PMG owner
// and protected DACL. It refuses a link or junction.
func RequireProtected(path string) error { return requireProtected(path) }

// RequireNotReparsePoint rejects a symbolic link or a junction at path.
// It accepts a path that does not exist.
func RequireNotReparsePoint(path string) error { return requireNotReparsePoint(path) }

func protectSystemPath(path string, _ os.FileMode) error { return protect(path) }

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
