package platform

import "runtime"

// Capability is a platform trait feature code asks about instead of naming an
// OS. Supports answers whether the current platform has it.
type Capability int

const (
	// ShellAliases is the shell alias layer PMG writes into rc files. Windows
	// has none: the .cmd shims on PATH are the whole interception layer there.
	ShellAliases Capability = iota
	// SystemInstall is a machine-wide `pmg setup install --system`.
	SystemInstall
	// MachineWidePath means a system install reaches every user through the
	// machine PATH, not a login-shell profile.
	MachineWidePath
	// EnforcingProxy is a root proxy daemon under kernel enforcement
	// (`pmg proxy start --enforce`). It is the only reader of the system CA
	// keypair.
	EnforcingProxy
	// OwnerOnlyFiles means a file has an owner uid and Unix mode bits, so pmg
	// can check that only its owner can read it, as for a credential file.
	OwnerOnlyFiles
	// KeychainTrustStore means the OS trust store of the CA is a keychain.
	// A check of CA trust runs security(1), which reads the keychain.
	KeychainTrustStore
	// OptInSandbox means the only sandbox is Microsoft MXC. The user turns it
	// on with sandbox.mxc, and it does not run in a PTY session.
	OptInSandbox
)

// Supports reports whether the current platform has the capability.
func Supports(c Capability) bool { return supports(c) }

// OSName is the runtime OS, for a diagnostic message or to key OS-specific
// data. Do not branch on it to decide behavior: ask Supports.
func OSName() string { return runtime.GOOS }
