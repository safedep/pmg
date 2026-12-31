//go:build !windows && !linux

package platform

func supports(c Capability) bool {
	switch c {
	case ShellAliases:
		return true
	case SystemInstall:
		return false
	case MachineWidePath:
		return false
	case OwnerOnlyFiles:
		return true
	case KeychainTrustStore:
		return true
	case EnforcingProxy:
		return false
	case OptInSandbox:
		return false
	}
	return false
}
