//go:build windows
// +build windows

package platform

import (
	"errors"

	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/sandbox"
)

// NewSandbox returns the MXC sandbox. It never starts MXC without sandbox.mxc,
// because official MXC builds send telemetry.
func NewSandbox() (sandbox.Sandbox, error) {
	if !Supported() {
		return nil, errors.New("PMG has no sandbox on Windows without sandbox.mxc: true")
	}
	return newMXCSandbox()
}

// Supported reports whether the user turned on MXC, the only sandbox that PMG
// has on Windows.
func Supported() bool { return config.Get().Config.Sandbox.MXC }
