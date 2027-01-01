package setup

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/alias"
	"github.com/safedep/pmg/internal/contract"
	"github.com/safedep/pmg/internal/platform"
	"github.com/safedep/pmg/internal/shim"
)

// issueSetupFailed is the issue code of a setup error that has no code of
// its own.
const issueSetupFailed toolcontract.IssueCode = "SETUP_FAILED"

// footprint names the entries that the setup of scope owns on this machine
// now. The config file is not one of them: pmg setup remove keeps it.
func footprint(scope toolcontract.Scope) ([]toolcontract.Wrote, error) {
	if scope == toolcontract.ScopeSystem {
		return systemFootprint()
	}

	// The aliases and the shims are read apart, so an error on one keeps the
	// entries of the other.
	var entries []toolcontract.Wrote
	var errs []error
	if platform.Supports(platform.ShellAliases) {
		aliases, err := aliasFootprint()
		if err != nil {
			errs = append(errs, err)
		}
		entries = append(entries, aliases...)
	}

	shimMgr, err := shim.NewDefaultShimManager()
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to create shim manager: %w", err))
	} else {
		entries = append(entries, shimMgr.Footprint()...)
	}
	// The alias source block and the shim PATH block can share one shell
	// startup file. The report names the file once.
	return uniqueEntries(entries), errors.Join(errs...)
}

func aliasFootprint() ([]toolcontract.Wrote, error) {
	cfg := alias.DefaultConfig()
	rcFileManager, err := alias.NewDefaultRcFileManager(config.Get().ConfigDir(), cfg.RcFileName)
	if err != nil {
		return nil, fmt.Errorf("failed to create alias manager: %w", err)
	}
	aliases, err := alias.New(cfg, rcFileManager).Footprint()
	if err != nil {
		return nil, fmt.Errorf("failed to find the alias files: %w", err)
	}
	return aliases, nil
}

// systemFootprint is a variable so that a test does not see the system setup
// of the host.
var systemFootprint = func() ([]toolcontract.Wrote, error) {
	if !platform.Supports(platform.SystemInstall) {
		return nil, nil
	}
	shimMgr, err := shim.NewSystemShimManager()
	if err != nil {
		return nil, fmt.Errorf("failed to create system shim manager: %w", err)
	}
	return shimMgr.Footprint(), nil
}

func uniqueEntries(entries []toolcontract.Wrote) []toolcontract.Wrote {
	seen := map[string]bool{}
	return slices.DeleteFunc(entries, func(w toolcontract.Wrote) bool {
		k := entryKey(w)
		if seen[k] {
			return true
		}
		seen[k] = true
		return false
	})
}

func entryKey(w toolcontract.Wrote) string {
	return strings.Join([]string{string(w.Kind), w.Path, w.Name, string(w.Scope)}, "\x00")
}

// setupConfigFile is the config file that the setup of scope can write.
func setupConfigFile(scope toolcontract.Scope) string {
	if scope == toolcontract.ScopeSystem {
		return config.SystemConfigFilePath()
	}
	return config.Get().UserConfigFilePath()
}

// reportSetup runs action, one setup command of scope, and reports its
// result. The report compares the entries of the setup and the config file
// before and after the action, so changed is true only when a file changed.
func reportSetup(scope toolcontract.Scope, action func() error) toolcontract.Report {
	before, beforeErr := footprint(scope)
	watched := append(entryPaths(before), setupConfigFile(scope))
	beforeStamps := stampAll(watched)

	err := action()

	after, afterErr := footprint(scope)
	afterStamps := stampAll(append(watched, entryPaths(after)...))
	changed := !sameStamps(beforeStamps, afterStamps) || !sameEntries(before, after)

	// A footprint that pmg cannot read makes changed unknown. The report
	// still names the error, and changed counts each path that it could read.
	err = errors.Join(err, beforeErr, afterErr)

	report := contract.NewReport()
	report.Result = setupResult(err, changed)
	report.Changed = &changed
	report.Wrote = after
	report.Issues = setupIssues(err)
	return report
}

// setupResult maps the outcome of a setup command to its result. An error
// after a change is partial. A refusal changes nothing.
func setupResult(err error, changed bool) toolcontract.Result {
	switch {
	case err == nil:
		return toolcontract.ResultOK
	case changed:
		return toolcontract.ResultPartial
	case hasErrorCode(err, errcodes.UnsupportedPlatform):
		return toolcontract.ResultNotSupported
	case hasErrorCode(err, errcodes.PermissionDenied):
		return toolcontract.ResultInvalidInput
	default:
		return toolcontract.ResultFailed
	}
}

func hasErrorCode(err error, code string) bool {
	ue, ok := usefulerror.AsUsefulError(err)
	return ok && ue.Code() == code
}

func setupIssues(err error) []toolcontract.Issue {
	if err == nil {
		return []toolcontract.Issue{}
	}
	ue, ok := usefulerror.AsUsefulError(err)
	if !ok || ue.Code() == "" {
		return []toolcontract.Issue{{Code: issueSetupFailed, Detail: err.Error()}}
	}
	return []toolcontract.Issue{{Code: issueCode(ue.Code()), Detail: ue.HumanError()}}
}

// issueCode turns an error code of pmg, such as PermissionDenied, into the
// form of an issue code, PERMISSION_DENIED.
func issueCode(code string) toolcontract.IssueCode {
	var b strings.Builder
	for i, r := range code {
		if i > 0 && unicode.IsUpper(r) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	return toolcontract.IssueCode(b.String())
}

func entryPaths(entries []toolcontract.Wrote) []string {
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Path != "" {
			paths = append(paths, e.Path)
		}
	}
	return paths
}

func sameEntries(a, b []toolcontract.Wrote) bool {
	ka, kb := make([]string, 0, len(a)), make([]string, 0, len(b))
	for _, w := range a {
		ka = append(ka, entryKey(w))
	}
	for _, w := range b {
		kb = append(kb, entryKey(w))
	}
	slices.Sort(ka)
	slices.Sort(kb)
	return slices.Equal(ka, kb)
}

// stamp is the mode, the time and the content digest of a path, or "" when
// the path does not exist. A write of the same bytes still changes the
// stamp, because it changes the time. A link adds its target and the stamp
// of the file it points to, because setup writes through a link to the
// config file.
func stamp(path string) string {
	info, err := os.Lstat(path)
	if err != nil {
		return ""
	}
	s := fmt.Sprintf("%v %d", info.Mode(), info.ModTime().UnixNano())
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return s
		}
		s += " -> " + target
		if info, err = os.Stat(path); err != nil {
			return s
		}
		s += fmt.Sprintf(" %v %d", info.Mode(), info.ModTime().UnixNano())
	}
	if info.Mode().IsRegular() {
		if data, err := os.ReadFile(path); err == nil {
			s += fmt.Sprintf(" %x", sha256.Sum256(data))
		}
	}
	return s
}

func stampAll(paths []string) map[string]string {
	stamps := make(map[string]string, len(paths))
	for _, p := range paths {
		if p != "" {
			stamps[p] = stamp(p)
		}
	}
	return stamps
}

// sameStamps compares two sets of stamps. A path that one set does not hold
// did not exist then.
func sameStamps(before, after map[string]string) bool {
	for p, s := range after {
		if before[p] != s {
			return false
		}
	}
	for p, s := range before {
		if after[p] != s {
			return false
		}
	}
	return true
}
