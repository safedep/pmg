//go:build unix

package platform

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func listenStopRequest() (<-chan struct{}, func(), error) {
	return nil, func() {}, nil
}

func requestStop(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("find process (pid %d): %w", pid, err)
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		if errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("pid %d: %w", pid, ErrNoStopListener)
		}
		return fmt.Errorf("send SIGTERM to pid %d: %w", pid, err)
	}
	return nil
}
