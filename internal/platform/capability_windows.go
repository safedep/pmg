package platform

func supports(c Capability) bool {
	switch c {
	case ShellAliases:
		return false
	case SystemInstall:
		return true
	case MachineWidePath:
		return true
	case OwnerOnlyFiles:
		return false
	case KeychainTrustStore:
		return false
	case EnforcingProxy:
		return false
	case OptInSandbox:
		return true
	}
	return false
}
