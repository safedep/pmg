package platform

import "os"

// ProtectSystemPath secures a path that PMG created or fully manages.
// On Unix, a privileged process sets root ownership and applies mode.
// On Unix, an unprivileged process leaves the path unchanged.
// On Windows, the function ignores mode and applies the PMG security descriptor.
// It refuses a Windows link or junction, and an object a standard user owns.
// It returns an error on Windows when the process is not elevated.
func ProtectSystemPath(path string, mode os.FileMode) error { return protectSystemPath(path, mode) }

// RemoveSystemFile removes a system file that PMG manages.
// A missing file is not an error.
// On Windows, it first requires administrative control of the two parent directories.
// The Windows parent directories must not be links or junctions.
func RemoveSystemFile(path string) error { return removeSystemFile(path) }
