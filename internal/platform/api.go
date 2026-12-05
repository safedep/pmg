// Package platform holds the directory, privilege and trust conventions of
// each operating system that PMG runs on. It imports nothing from config,
// shim or cmd.
package platform

import (
	"errors"
	"os"
	"path/filepath"
)

// Dirs are the base directories of one account, in the convention of the OS.
type Dirs struct {
	Config string
	Cache  string
	Data   string
}

// HomeDirs derives the base directories from a home directory alone.
// It reads no environment variable, so a HOME or XDG_* value that sudo
// preserved from another account cannot steer it.
func HomeDirs(home string) Dirs { return homeDirs(home) }

// UserCacheDir returns the base directory for the current user's cache.
func UserCacheDir() (string, error) { return userCacheDir() }

// UserDataDir returns the base directory for the current user's data that is
// neither config nor cache. Linux follows XDG_DATA_HOME. macOS and Windows
// have no separate data location.
func UserDataDir() (string, error) { return userDataDir() }

// UserConfigDirRoams reports whether the user config directory travels with a
// roaming profile. Machine-local state such as logs then belongs beside the
// data instead.
const UserConfigDirRoams = userConfigDirRoams

// SystemConfigDir returns the directory of the managed config that governs
// every user. It returns "" when the OS has no such location or the shell
// cannot resolve it.
func SystemConfigDir() string { return systemConfigDir() }

// SharedManagedFilePaths returns the paths where MDM can write the shared
// managed file of all SafeDep tools. The Control Tower spec names
// /etc/safedep/cloud.yml. The file next to the managed config directory of PMG
// covers macOS and Windows until dry/cloud/managed names their paths.
func SharedManagedFilePaths() []string {
	paths := extraSharedManagedFilePaths()
	if dir := systemConfigDir(); dir != "" {
		paths = append(paths, filepath.Join(filepath.Dir(dir), "cloud.yml"))
	}
	return paths
}

// SystemBinDir returns the directory of the system-wide shims. It returns ""
// when the shell cannot resolve it.
func SystemBinDir() string { return systemBinDir() }

// SystemProfilePath returns the login-shell snippet that puts SystemBinDir on
// PATH. It returns "" where the machine PATH carries the directory instead.
func SystemProfilePath() string { return systemProfilePath() }

// IsTransientAcceptError reports whether err is the OS saying that accept
// failed for a reason that clears on its own, such as the descriptor limit.
// A listener keeps accepting after one. Any other error ends the listener.
// Linux names the errno values. Every other platform reports false.
func IsTransientAcceptError(err error) bool { return isTransientAcceptError(err) }

// ParentProcessName returns the file name of the image that started this
// process, for example "pwsh.exe". Windows only. Unix returns
// errors.ErrUnsupported, because SHELL answers the question there.
func ParentProcessName() (string, error) { return parentProcessName() }

// IsProcessAlive reports whether pid is a live process. Unix probes with
// signal 0 and treats a Linux zombie as exited. Windows waits on the process
// handle with a zero timeout.
func IsProcessAlive(pid int) bool { return isProcessAlive(pid) }

// ErrNoStopListener reports that a process cannot receive a stop request. It
// has exited, or on Windows the PID now belongs to another program.
var ErrNoStopListener = errors.New("process does not listen for a stop request")

// ListenStopRequest returns a channel that closes when another process calls
// RequestStop with this PID, and a function that releases the listener. Unix
// returns a nil channel, because the process gets SIGTERM from os/signal.
// Windows has no SIGTERM, so it waits on a named event in its Windows session.
func ListenStopRequest() (<-chan struct{}, func(), error) { return listenStopRequest() }

// RequestStop asks process pid to stop. Unix sends SIGTERM. Windows sets the
// stop event of pid. Both return ErrNoStopListener when pid cannot receive it.
func RequestStop(pid int) error { return requestStop(pid) }

// IsZombieProcess reports whether pid has exited and waits for its parent to
// reap it. Linux reads the state from /proc. A read or parse failure, and
// every other platform, reports false.
func IsZombieProcess(pid int) bool { return isZombieProcess(pid) }

// FileOwnerUID returns the uid that owns info. ok is false where the OS has
// no uid, as on Windows.
func FileOwnerUID(info os.FileInfo) (uid uint32, ok bool) { return fileOwnerUID(info) }
