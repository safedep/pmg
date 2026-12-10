// Package cloudauth resolves the SafeDep Cloud credentials of pmg. Audit
// sync, the policy fetch and the authenticated analyzer use it, so they use
// the same credentials.
package cloudauth

import (
	"errors"
	"fmt"
	"os"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/errcodes"
)

// ResolveCredentials resolves the SafeDep Cloud API key credentials with the
// resolver that the SafeDep tools share: SAFEDEP_API_KEY and
// SAFEDEP_TENANT_ID first, then the key storage that the user cloud file
// names. It returns the credentials and a close function that releases the
// keychain. The close function is never nil.
//
// A credential file in CredentialFileEnv takes precedence over both. A file
// that pmg cannot use is an error, so pmg does not fall back to the
// credentials of another tenant.
//
// An invalid user cloud file is a usefulerror with the code
// errcodes.InvalidUserCloudFile that wraps cloud.ErrInvalidUserCloudFile.
// pmg then does not know where the key is, and it must not run as if the user
// had no login.
func ResolveCredentials() (*cloud.Credentials, func() error, error) {
	noop := func() error { return nil }
	if path := os.Getenv(CredentialFileEnv); path != "" {
		creds, err := credentialFileResolver{path: path}.Resolve()
		if err != nil {
			return nil, noop, fmt.Errorf("failed to resolve cloud credentials from %s: %w", CredentialFileEnv, err)
		}
		return creds, noop, nil
	}

	resolver, err := cloud.NewDefaultCredentialResolver(cloud.CredentialTypeAPIKey)
	if err != nil {
		return nil, noop, fmt.Errorf("failed to create the cloud credential resolver: %w", err)
	}

	creds, err := resolveDefault(resolver)
	if err != nil {
		if closeErr := resolver.Close(); closeErr != nil {
			log.Warnf("failed to close the cloud credential resolver: %v", closeErr)
		}
		if errors.Is(err, cloud.ErrInvalidUserCloudFile) {
			return nil, noop, invalidUserCloudFileError(err)
		}
		return nil, noop, fmt.Errorf("failed to resolve cloud credentials: %w", err)
	}

	return creds, resolver.Close, nil
}

// resolveDefault refuses the workload identity exchange of the shared
// resolver. Each pmg process would get its own workload credential and keep it
// until it expires, because pmg has no step that revokes it. The PMG GitHub
// Action exchanges once for the job and gives pmg the credential in
// CredentialFileEnv.
func resolveDefault(resolver cloud.CredentialResolver) (*cloud.Credentials, error) {
	creds, err := resolver.Resolve()
	if err != nil {
		return nil, err
	}
	if creds.Source() == cloud.CredentialSourceWorkloadIdentity {
		return nil, fmt.Errorf("%w: SAFEDEP_TENANT_ID is set but SAFEDEP_API_KEY is not. "+
			"pmg does not exchange the workload identity of the job itself. Use the PMG GitHub Action, "+
			"or set %s to the file of 'pmg cloud workload exchange', or set SAFEDEP_API_KEY",
			cloud.ErrIncompleteCredentials, CredentialFileEnv)
	}
	return creds, nil
}

// NewCredentialStore opens the credential store that ResolveCredentials
// reads: the keychain profile of SAFEDEP_PROFILE, in the key storage that the
// user cloud file names. An invalid user cloud file is the usefulerror of
// ResolveCredentials.
func NewCredentialStore() (cloud.CredentialStore, error) {
	store, err := cloud.NewKeychainCredentialStore(cloud.WithProfile(cloud.ResolveProfile("")))
	if errors.Is(err, cloud.ErrInvalidUserCloudFile) {
		return nil, invalidUserCloudFileError(err)
	}
	return store, err
}

func invalidUserCloudFileError(err error) error {
	return usefulerror.NewUsefulError().
		Wrap(err).
		WithCode(errcodes.InvalidUserCloudFile).
		WithHumanError("pmg cannot read the key storage from " + userCloudFileName()).
		WithHelp(UserCloudFileHelp())
}

// UserCloudFileHelp says how the user fixes an invalid user cloud file.
func UserCloudFileHelp() string {
	return fmt.Sprintf("Correct or remove %s. Set cloud.key_storage to %q or %q",
		userCloudFileName(), cloud.KeyStorageKeychain, cloud.KeyStorageFile)
}

func userCloudFileName() string {
	path, err := cloud.UserCloudFilePath()
	if err != nil {
		return "the SafeDep user cloud file"
	}
	return path
}
