package platform

import (
	"errors"
	"math"
	"path/filepath"

	"github.com/safedep/dry/log"
	"golang.org/x/sys/windows"
)

const stillActive uint32 = 259

func parentProcessName() (string, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(windows.Getppid()))
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(handle) }()

	var buf [windows.MAX_LONG_PATH]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return filepath.Base(windows.UTF16ToString(buf[:size])), nil
}

func isProcessAlive(pid int) bool {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return false
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return exitCodeStillActive(pid)
	}
	if err != nil {
		return false
	}
	defer closeProcessHandle(handle, pid)

	event, err := windows.WaitForSingleObject(handle, 0)
	return err == nil && event == uint32(windows.WAIT_TIMEOUT)
}

// exitCodeStillActive serves a process that refuses SYNCHRONIZE. It reads a
// process that exited with code 259 as alive, so it is only the fallback.
func exitCodeStillActive(pid int) bool {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer closeProcessHandle(handle, pid)

	var exitCode uint32
	if err := windows.GetExitCodeProcess(handle, &exitCode); err != nil {
		return false
	}
	return exitCode == stillActive
}

func closeProcessHandle(handle windows.Handle, pid int) {
	if err := windows.CloseHandle(handle); err != nil {
		log.Warnf("platform: close process handle for pid %d: %v", pid, err)
	}
}
