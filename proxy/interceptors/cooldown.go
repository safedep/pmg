package interceptors

import (
	"fmt"
	"io"
	"net/http"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	recordv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/policy/record/v1"
	"github.com/Masterminds/semver"
	"github.com/safedep/dry/api/pb"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/policy/match"
	pmgconfig "github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/internal/models"
	"github.com/safedep/pmg/proxy"
)

// cooldownPolicy gives a cooldown handler the policy that applies to a
// request: the cooldown window comes from the interceptor, and the trust
// entries with scope COOLDOWN from this policy.
type cooldownPolicy struct {
	source cloudpolicy.Source
}

func (c cooldownPolicy) current() *cloudpolicy.Policy {
	return currentPolicy(c.source)
}

// policySetter is a cooldown handler that takes the policy source of its
// interceptor.
type policySetter interface {
	setPolicySource(cloudpolicy.Source)
}

func (c *cooldownPolicy) setPolicySource(src cloudpolicy.Source) {
	c.source = src
}

// withCooldownPolicy sets the policy source of a cooldown handler.
func withCooldownPolicy[H policySetter](h H, src cloudpolicy.Source) H {
	h.setPolicySource(src)
	return h
}

// cooldownPackageVersion builds the PackageVersion used in cooldown audit
// events and stats.
func cooldownPackageVersion(ecosystem packagev1.Ecosystem, name, version string) *packagev1.PackageVersion {
	pv := &packagev1.PackageVersion{}
	pv.SetPackage(&packagev1.Package{})
	pv.GetPackage().SetName(name)
	pv.GetPackage().SetEcosystem(ecosystem)
	pv.SetVersion(version)
	return pv
}

// forceUncompressedNonConditionalResponse makes the upstream response
// always a fresh, uncompressed body: a response modifier gets raw bytes
// with no decompression, and a conditional GET can otherwise come back as a
// bodyless 304. Callers still own any Accept override of their own.
func forceUncompressedNonConditionalResponse(headers http.Header) {
	headers.Set("Accept-Encoding", "identity")
	headers.Del("If-None-Match")
	headers.Del("If-Modified-Since")
}

// cooldownFetchClient fetches publish-time metadata out-of-band, straight to
// the upstream registry rather than back through PMG's own in-process proxy
// (which would re-intercept the request). It honors the process' own proxy
// environment, not the child's injected one.
//
// It does not follow a redirect of a request with an Authorization header.
// Go keeps the header on a redirect to the same host or a subdomain, also to
// plain HTTP, so a redirect could send the registry token to a URL that the
// user did not configure. The fetch then fails and the cooldown fails open.
// A CheckRedirect function replaces the default limit of Go, so the function
// keeps that limit.
var cooldownFetchClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if via[0].Header.Get("Authorization") != "" {
			return http.ErrUseLastResponse
		}
		if len(via) >= cooldownFetchMaxRedirects {
			return fmt.Errorf("stopped after %d redirects", cooldownFetchMaxRedirects)
		}
		return nil
	},
}

// cooldownFetchMaxRedirects is the default redirect limit of net/http.
const cooldownFetchMaxRedirects = 10

// cooldownFetch reads rawURL out-of-band and returns the body of an HTTP 200
// response. It sends authorization when it is not empty. Any failure means no
// body, so the caller fails open.
func cooldownFetch(ctx *proxy.RequestContext, rawURL, authorization string, maxBytes int64) ([]byte, bool) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		log.Warnf("[%s] Cooldown: invalid URL %s: %v", ctx.RequestID, rawURL, err)
		return nil, false
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}

	resp, err := cooldownFetchClient.Do(req)
	if err != nil {
		log.Warnf("[%s] Cooldown: failed to fetch %s: %v", ctx.RequestID, rawURL, err)
		return nil, false
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Warnf("[%s] Cooldown: failed to close the response of %s: %v", ctx.RequestID, rawURL, err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		log.Warnf("[%s] Cooldown: fetching %s returned HTTP %d", ctx.RequestID, rawURL, resp.StatusCode)
		return nil, false
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		log.Warnf("[%s] Cooldown: failed to read %s: %v", ctx.RequestID, rawURL, err)
		return nil, false
	}
	return body, true
}

// cooldownCheckDownload runs the download-time cooldown gate shared by
// ecosystems that enforce at download rather than by metadata stripping alone.
// publishTime resolves the version's publish time (cache lookup plus any
// out-of-band fetch); when it fails, cooldown fails open — malware analysis
// still runs. handled=false lets the request continue to analysis.
func cooldownCheckDownload(
	ctx *proxy.RequestContext,
	ecosystem packagev1.Ecosystem,
	name, version string,
	cooldownDays int,
	statsCollector *AnalysisStatsCollector,
	policy *cloudpolicy.Policy,
	publishTime func() (time.Time, bool),
) (*proxy.InterceptorResponse, bool) {
	skip := pmgconfig.CooldownSkip(ecosystem, name)
	if skip.SkipAll || pmgconfig.IsTrustedPackageRef(ecosystem, name, version) {
		return nil, false
	}

	published, ok := publishTime()
	if !ok {
		log.Warnf("[%s] Cooldown: no publish time available for %s@%s; cooldown not enforced for this download", ctx.RequestID, name, version)
		return nil, false
	}

	within, daysAgo, daysLeft := cooldownIsWithinWindow(published, cooldownDays)
	if !within {
		return nil, false
	}

	if skip.ExemptsVersion(version) {
		auditCooldownSkips(ctx.RequestID, ecosystem, name, cooldownExemptions{skipListed: []string{version}})
		return nil, false
	}

	if trust, ok := policy.TrustCooldown(ecosystem, name, version); ok {
		auditCooldownSkips(ctx.RequestID, ecosystem, name, cooldownExemptions{ruleTrusted: map[string]cloudpolicy.RuleMatch{version: trust}})
		return nil, false
	}

	log.Infof("[%s] Cooldown: blocking %s@%s published %d day(s) ago (%d day cooldown, %d remaining)",
		ctx.RequestID, name, version, daysAgo, cooldownDays, daysLeft)

	citation := policy.CooldownCitation()
	if statsCollector != nil {
		statsCollector.RecordCooldownBlocked(name, version, published, daysAgo, daysLeft, cooldownDays, citation.GetRevision())
	}

	audit.LogDependencyCooldown(cooldownPackageVersion(ecosystem, name, version), published, cooldownDays, daysAgo, daysLeft,
		citation)

	return &proxy.InterceptorResponse{
		Action:      proxy.ActionBlock,
		BlockCode:   http.StatusForbidden,
		BlockReason: proxy.BlockReasonDependencyCooldown,
		BlockContext: &proxy.BlockContext{
			Ecosystem:              ecosystem,
			PackageName:            name,
			PackageVersion:         version,
			CooldownDays:           cooldownDays,
			CooldownDaysAgo:        daysAgo,
			CooldownDaysLeft:       daysLeft,
			CooldownPolicyRevision: citation.GetRevision(),
		},
	}, true
}

// cooldownExemptions describes the in-window versions that survive cooldown
// stripping and why. all is the full exempt set. skipListed is the subset
// attributable to dependency_cooldown.skip, and ruleTrusted is the subset
// that a cloud trust entry with scope COOLDOWN exempts. Only these two sets
// produce an audit event. trusted versions surface as install_trusted_allowed
// via the proxy fast-allow gate at download time.
type cooldownExemptions struct {
	all         map[string]bool
	skipListed  []string
	ruleTrusted map[string]cloudpolicy.RuleMatch
}

// cooldownExemptVersions classifies the versions that must survive stripping
// even though they fall within the cooldown window: those trusted via
// trusted_packages, on the dependency_cooldown.skip list, or exempt by a cloud
// trust entry with scope COOLDOWN. The cloud check runs for each version, so
// a trust entry with a vers range exempts only the versions in it. Only in-window
// versions are examined, bounding the per-version trusted lookup to recent
// releases rather than the full (potentially large) version history. A version
// that is both trusted and skip-listed is attributed to trusted, mirroring the
// download-path precedence where the fast-allow gate wins.
func cooldownExemptVersions(ecosystem packagev1.Ecosystem, name string, skip pmgconfig.CooldownSkipInfo, policy *cloudpolicy.Policy, dates map[string]time.Time, cooldownDays int) cooldownExemptions {
	exempt := cooldownExemptions{all: make(map[string]bool), ruleTrusted: make(map[string]cloudpolicy.RuleMatch)}
	for v, publishDate := range dates {
		if within, _, _ := cooldownIsWithinWindow(publishDate, cooldownDays); !within {
			continue
		}
		switch {
		case pmgconfig.IsTrustedPackageRef(ecosystem, name, v):
			exempt.all[v] = true
		case skip.SkipAll:
			// A whole-package skip is one waiver, not a per-version exemption:
			// keep the version but never emit per-version audit events.
			// HandleMetadataRequest also short-circuits this case upstream.
			exempt.all[v] = true
		case skip.ExemptsVersion(v):
			exempt.all[v] = true
			exempt.skipListed = append(exempt.skipListed, v)
		default:
			if trust, ok := policy.TrustCooldown(ecosystem, name, v); ok {
				exempt.all[v] = true
				exempt.ruleTrusted[v] = trust
			}
		}
	}
	return exempt
}

// auditCooldownSkips emits one dependency_cooldown_skipped audit event per
// version that the skip list exempted from an active cooldown window, and one
// rule_trusted event per version that a cloud trust entry exempted. It is
// called where publish dates are known, so the event only fires for versions
// a live cooldown would otherwise have stripped.
func auditCooldownSkips(requestID string, ecosystem packagev1.Ecosystem, name string, exempt cooldownExemptions) {
	for _, version := range exempt.skipListed {
		log.Infof("[%s] Cooldown: %s@%s exempt by %s", requestID, name, version, audit.CooldownSkipReason)
		audit.LogCooldownSkipped(cooldownPackageVersion(ecosystem, name, version))
	}
	for version, trust := range exempt.ruleTrusted {
		log.Infof("[%s] Cooldown: %s@%s exempt by rule %s", requestID, name, version, trust.Rule.ID)
		audit.LogRuleTrusted(cooldownPackageVersion(ecosystem, name, version), trust.Rule.ID, match.ScopeCooldown.String(), trust.Citation)
	}
}

// cooldownIsWithinWindow reports whether a version published at publishDate is still
// within the cooldown window of cooldownDays. Returns withinCooldown, daysSincePublish,
// and daysRemaining.
func cooldownIsWithinWindow(publishDate time.Time, cooldownDays int) (withinCooldown bool, daysSincePublish int, daysRemaining int) {
	daysSincePublish = int(time.Since(publishDate).Hours() / 24)
	if daysSincePublish < 0 {
		daysSincePublish = 0
	}
	daysRemaining = cooldownDays - daysSincePublish
	if daysRemaining < 0 {
		daysRemaining = 0
	}
	return daysSincePublish < cooldownDays, daysSincePublish, daysRemaining
}

// cooldownOldestVersion returns the version with the earliest publish date.
// When all versions are in cooldown, this is the one closest to exiting the window.
func cooldownOldestVersion(dates map[string]time.Time) (string, time.Time) {
	var oldest string
	var oldestTime time.Time
	for version, publishDate := range dates {
		if oldestTime.IsZero() || publishDate.Before(oldestTime) {
			oldest = version
			oldestTime = publishDate
		}
	}
	return oldest, oldestTime
}

// recordCooldownStats records the outcome of a metadata strip. Two cases are
// definite blocks: all versions stripped (remaining == 0, reported via the
// oldest stripped version, closest to exiting cooldown) and a stripped CLI-pinned
// version. Anything else is recorded as a withheld hint: the resolver had
// eligible versions to fall back to, but may still fail when a dependency
// requires exactly a stripped version (a transitive exact pin), so the report
// can surface the withheld set if the install fails.
func recordCooldownStats(statsCollector *AnalysisStatsCollector, ecosystem packagev1.Ecosystem, packageName string, pinnedVersion string, dates map[string]time.Time, stripped []string, remaining int, cooldownDays int, citation *recordv1.DecisionCitation) {
	if statsCollector == nil || len(stripped) == 0 {
		return
	}

	logCooldown := func(version string, publishDate time.Time, daysAgo, daysLeft int) {
		statsCollector.RecordCooldownBlocked(packageName, version, publishDate, daysAgo, daysLeft, cooldownDays, citation.GetRevision())
		audit.LogDependencyCooldown(cooldownPackageVersion(ecosystem, packageName, version), publishDate, cooldownDays, daysAgo, daysLeft, citation)
	}

	if remaining == 0 {
		// dates can hold a version that the registry no longer serves, such as
		// an unpublished npm version whose "time" entry stays.
		strippedDates := make(map[string]time.Time, len(stripped))
		for _, v := range stripped {
			strippedDates[v] = dates[v]
		}
		oldestVer, oldestDate := cooldownOldestVersion(strippedDates)
		if oldestVer != "" {
			_, daysAgo, daysLeft := cooldownIsWithinWindow(oldestDate, cooldownDays)
			logCooldown(oldestVer, oldestDate, daysAgo, daysLeft)
		}
		return
	}

	// Membership in the stripped set, not window membership, decides the
	// pinned block: an in-window pinned version that survived stripping via
	// the skip list or trusted_packages is installable and must not be
	// reported as blocked.
	strippedByKey := make(map[string]string, len(stripped))
	for _, v := range stripped {
		strippedByKey[pb.NewPackageVersionFromParts(ecosystem, packageName, v).Key()] = v
	}

	pinnedKey := pb.NewPackageVersionFromParts(ecosystem, packageName, pinnedVersion).Key()
	if strippedVersion, ok := strippedByKey[pinnedKey]; pinnedVersion != "" && ok {
		pinnedDate := dates[strippedVersion]
		_, daysAgo, daysLeft := cooldownIsWithinWindow(pinnedDate, cooldownDays)
		logCooldown(pinnedVersion, pinnedDate, daysAgo, daysLeft)
		return
	}

	withheld := make([]models.CooldownWithheldVersion, 0, len(stripped))
	for _, v := range stripped {
		_, _, daysLeft := cooldownIsWithinWindow(dates[v], cooldownDays)
		withheld = append(withheld, models.CooldownWithheldVersion{Version: v, DaysLeft: daysLeft})
	}
	statsCollector.RecordCooldownWithheld(packageName, withheld)
}

// cooldownHighestStableVersion returns the highest stable (non-prerelease) version
// among candidates that does not exceed upperBound, ordered by semver. This mirrors
// what npm treats as the "latest" dist-tag.
//
// Prerelease versions are excluded — semver classifies both alpha builds
// (e.g. 1.2.0-alpha.1) and platform-specific builds (e.g. 1.2.0-win32-arm64) as
// prereleases, so neither can be promoted to latest. Unparseable versions are skipped.
//
// upperBound is the version dist-tags.latest currently points to. Bounding by it keeps
// a repaired latest on the lineage the maintainer marked as latest, rather than
// promoting a higher major/minor published under a different channel (e.g. `next`).
// An empty or unparseable upperBound applies no upper bound.
func cooldownHighestStableVersion(candidates []string, upperBound string) string {
	var bound *semver.Version
	if upperBound != "" {
		if b, err := semver.NewVersion(upperBound); err == nil {
			// If latest itself points to a prerelease/platform build (e.g.
			// 1.0.0-win32-arm64), bound to its base release. The bound represents a
			// release line, and semver ranks 1.0.0 > 1.0.0-win32-arm64, so without
			// this the stable counterpart on the same line would be wrongly excluded.
			if b.Prerelease() != "" {
				if base, err := semver.NewVersion(fmt.Sprintf("%d.%d.%d", b.Major(), b.Minor(), b.Patch())); err == nil {
					b = base
				}
			}
			bound = b
		}
	}

	var latest string
	var latestVer *semver.Version
	for _, version := range candidates {
		ver, err := semver.NewVersion(version)
		if err != nil {
			continue
		}
		if ver.Prerelease() != "" {
			continue
		}
		if bound != nil && ver.GreaterThan(bound) {
			continue
		}
		if latestVer == nil || ver.GreaterThan(latestVer) {
			latest = version
			latestVer = ver
		}
	}
	return latest
}
