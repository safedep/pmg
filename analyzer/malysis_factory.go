package analyzer

import (
	"errors"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/internal/cloudauth"
)

type credentialsResolver func() (*cloud.Credentials, func() error, error)

// NewMalysisAnalyzer creates the malysis query analyzer best suited for the
// current environment. When SafeDep Cloud credentials are available (via
// keychain or environment), it returns an authenticated analyzer that queries
// api.safedep.io and honors tenant-specific package exclusions, degrading to
// the unauthenticated community analyzer if the API rejects the credentials.
// When no credentials are available, it returns the community analyzer.
func NewMalysisAnalyzer(config MalysisQueryAnalyzerConfig) (PackageVersionAnalyzer, error) {
	return newMalysisAnalyzer(config, cloudauth.ResolveCredentials)
}

func newMalysisAnalyzer(config MalysisQueryAnalyzerConfig,
	resolveCredentials credentialsResolver) (PackageVersionAnalyzer, error) {
	community, err := NewMalysisQueryAnalyzer(config)
	if err != nil {
		return nil, err
	}

	creds, closeResolver, err := resolveCredentials()
	if isCloudSetupError(err) {
		message := "PMG uses the community malware analysis, because the SafeDep Cloud login does not apply. " + setupErrorText(err)
		log.Warnf("%s: %v", message, err)
		if config.Warn != nil {
			config.Warn(message)
		}
		return withCache(community, config), nil
	}
	if err != nil {
		log.Debugf("SafeDep Cloud credentials unavailable, using community malysis analyzer: %v", err)
		return withCache(community, config), nil
	}
	defer func() {
		if closeErr := closeResolver(); closeErr != nil {
			log.Warnf("failed to close credential resolver: %v", closeErr)
		}
	}()

	authenticated, err := NewMalysisAuthenticatedQueryAnalyzer(config, creds)
	if err != nil {
		return nil, err
	}

	log.Debugf("SafeDep Cloud credentials found, using authenticated malysis analyzer with community fallback")
	return withCache(newMalysisFallbackAnalyzer(authenticated, community), config), nil
}

// withCache wraps a in a read-through cache decorator when one is configured.
func withCache(a PackageVersionAnalyzer, config MalysisQueryAnalyzerConfig) PackageVersionAnalyzer {
	if config.Cache == nil {
		return a
	}
	return newMalysisCachingAnalyzer(a, config.Cache)
}

// isCloudSetupError reports whether the credentials exist but a setup error
// hides them. The user must see it, because the tenant exclusions of the login
// do not apply.
func isCloudSetupError(err error) bool {
	return errors.Is(err, cloud.ErrInvalidUserCloudFile) || errors.Is(err, cloud.ErrIncompleteCredentials)
}

func setupErrorText(err error) string {
	usefulErr, ok := usefulerror.AsUsefulError(err)
	if !ok {
		return err.Error()
	}
	return usefulErr.HumanError() + ". " + usefulErr.Help()
}
