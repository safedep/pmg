package platform

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/safedep/dry/log"
	"golang.org/x/sys/windows"
)

// The event lives in the Local namespace, which each Windows session has for
// itself. A stop request from another session cannot see it.
func stopEventName(pid int) string {
	return fmt.Sprintf(`Local\pmg-stop-%d`, pid)
}

func listenStopRequest() (<-chan struct{}, func(), error) {
	name, err := windows.UTF16PtrFromString(stopEventName(os.Getpid()))
	if err != nil {
		return nil, nil, fmt.Errorf("encode stop event name: %w", err)
	}
	handle, err := windows.CreateEvent(nil, 1, 0, name)
	if err != nil {
		if handle != 0 {
			if cerr := windows.CloseHandle(handle); cerr != nil {
				log.Warnf("platform: close existing stop event handle: %v", cerr)
			}
		}
		return nil, nil, fmt.Errorf("create stop event: %w", err)
	}

	stopCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(stopCh)
		if _, werr := windows.WaitForSingleObject(handle, windows.INFINITE); werr != nil {
			log.Warnf("platform: wait for stop event: %v", werr)
		}
	}()

	var once sync.Once
	release := func() {
		once.Do(func() {
			if serr := windows.SetEvent(handle); serr != nil {
				log.Warnf("platform: set stop event during release: %v", serr)
			}
			<-done
			if cerr := windows.CloseHandle(handle); cerr != nil {
				log.Warnf("platform: close stop event handle: %v", cerr)
			}
		})
	}
	return stopCh, release, nil
}

func requestStop(pid int) error {
	name, err := windows.UTF16PtrFromString(stopEventName(pid))
	if err != nil {
		return fmt.Errorf("encode stop event name: %w", err)
	}
	handle, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		if !inThisSession(pid) {
			return fmt.Errorf("pid %d runs in another Windows session or cannot be checked. Stop it from its own session: %w", pid, err)
		}
		return fmt.Errorf("pid %d: %w", pid, ErrNoStopListener)
	}
	if err != nil {
		return fmt.Errorf("open stop event of pid %d: %w", pid, err)
	}
	defer func() {
		if cerr := windows.CloseHandle(handle); cerr != nil {
			log.Warnf("platform: close stop event handle of pid %d: %v", pid, cerr)
		}
	}()
	if err := windows.SetEvent(handle); err != nil {
		return fmt.Errorf("set stop event of pid %d: %w", pid, err)
	}
	return nil
}

// inThisSession reports false when either lookup fails, so a caller keeps the
// state of a process that it cannot place.
func inThisSession(pid int) bool {
	var theirs, ours uint32
	if err := windows.ProcessIdToSessionId(uint32(pid), &theirs); err != nil {
		return false
	}
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &ours); err != nil {
		return false
	}
	return theirs == ours
}
