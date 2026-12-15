package errcodes

const (
	InvalidArgument               = "InvalidArgument"
	PermissionDenied              = "PermissionDenied"
	NotFound                      = "NotFound"
	Timeout                       = "Timeout"
	Canceled                      = "Canceled"
	UnexpectedEOF                 = "UnexpectedEOF"
	Lifecycle                     = "Lifecycle"
	Network                       = "Network"
	PackageManagerExecutionFailed = "PackageManagerExecutionFailed"
	PackageManagerNotFound        = "PackageManagerNotFound"
	BubblewrapNotFound            = "BubblewrapNotFound"

	// Package manager error codes.
	PackageParseFailed      = "PackageParseFailed"
	PackageAuthorNotFound   = "PackageAuthorNotFound"
	GitHubRateLimitExceeded = "GitHubRateLimitExceeded"

	// Certificate trust store error codes.
	CertGeneration      = "CertGeneration"
	CertPersistence     = "CertPersistence"
	CertTrustStore      = "CertTrustStore"
	UnsupportedPlatform = "UnsupportedPlatform"

	// Sandbox error codes. SandboxRequiresProxy is returned when a sandbox
	// policy enables network_via_proxy_only but no PMG proxy is running to
	// confine traffic to.
	SandboxRequiresProxy = "SandboxRequiresProxy"
	// SandboxPolicyDisabled is returned when `pmg sandbox exec` finds its
	// policy disabled in the config. The command never runs unsandboxed.
	SandboxPolicyDisabled = "SandboxPolicyDisabled"
	// SandboxPolicyInvalid is returned when a sandbox policy holds a rule
	// pmg cannot apply.
	SandboxPolicyInvalid = "SandboxPolicyInvalid"

	// Proxy error codes. ProxyPolicyViolation is returned when the proxy blocked
	// one or more packages by policy (malware, dependency cooldown, or a denied
	// suspicious package) and the run was gated with --fail-on-violation.
	// InvalidProxyRegistries is returned when proxy.registries fails
	// validation, so PMG aborts startup rather than running unprotected.
	ProxyPolicyViolation   = "ProxyPolicyViolation"
	InvalidProxyRegistries = "InvalidProxyRegistries"

	// InvalidBlockedPackages is returned when an entry of blocked_packages
	// does not parse. PMG aborts, because a block it drops does not apply.
	InvalidBlockedPackages = "InvalidBlockedPackages"

	// Enforce error codes. EnforceRequirements is returned when the host
	// cannot attach the kernel programs: a missing capability, no kernel
	// BTF, or no cgroup v2. EnforceRequiresTrustedCA is returned when the
	// PMG CA is not in the system trust store, which every enforced client
	// depends on.
	EnforceRequirements      = "EnforceRequirements"
	EnforceRequiresTrustedCA = "EnforceRequiresTrustedCA"
	EnforceAlreadyActive     = "EnforceAlreadyActive"

	// Cloud error codes. CloudCredentialsNotFound is returned when a cloud
	// operation needs SafeDep Cloud credentials but none are configured in the
	// keychain or environment.
	CloudCredentialsNotFound = "CloudCredentialsNotFound"

	// InvalidUserCloudFile is returned when the SafeDep user cloud file
	// exists but pmg cannot read cloud.key_storage from it. pmg then does
	// not know where the API key is, and it does not guess.
	InvalidUserCloudFile = "InvalidUserCloudFile"

	// IncompleteCloudCredentials is returned when a credential source holds
	// one half of the SafeDep Cloud credentials. pmg then does not read the
	// next source.
	IncompleteCloudCredentials = "IncompleteCloudCredentials"

	// InvalidEndpointID is returned when cloud sync is on and the endpoint id
	// that pmg resolves is not valid. Each check-in and each policy fetch
	// would fail, so pmg stops.
	InvalidEndpointID = "InvalidEndpointID"

	// Workload identity error codes. WorkloadIdentityNotFound is returned when
	// the environment has no workload identity, such as a GitHub Actions job
	// without "id-token: write". WorkloadExchangeRefused is returned when
	// SafeDep Cloud refuses the exchange. The GitHub Action reads both codes.
	WorkloadIdentityNotFound = "WorkloadIdentityNotFound"
	WorkloadExchangeRefused  = "WorkloadExchangeRefused"

	// UserDirUnresolved is returned when neither the environment nor the
	// user database gives the home directory of the current user.
	UserDirUnresolved = "UserDirUnresolved"

	// Unknown mirrors the default code that dry/usefulerror returns for errors
	// created without an explicit code, so unset and explicitly-unknown errors
	// classify identically (e.g. the bug-report hint in ui.ErrorExit).
	Unknown = "unknown"
)
