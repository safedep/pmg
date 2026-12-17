package setup

import (
	"fmt"
	"io"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/contract"
	"github.com/safedep/pmg/internal/doctor"
	"github.com/safedep/pmg/internal/updatecheck"
	"github.com/spf13/cobra"
)

// The issue codes of pmg status.
const (
	// issueManagedConfigIgnored: a managed config file is present, and pmg
	// does not obey it.
	issueManagedConfigIgnored toolcontract.IssueCode = "MANAGED_CONFIG_IGNORED"
	// issueConfigIgnored: the config file of the user does not load, and
	// pmg uses its defaults.
	issueConfigIgnored toolcontract.IssueCode = "CONFIG_IGNORED"
	// issueSetupUnreadable: pmg cannot list the entries of its setup.
	issueSetupUnreadable toolcontract.IssueCode = "SETUP_UNREADABLE"
)

// toolStatus is the output of pmg status -o json. It is a report of the
// SafeDep tool contract. It keeps each key of pmg setup info --json at its
// place, so a reader of that report reads this one too.
type toolStatus struct {
	Schema  string               `json:"schema"`
	Tool    string               `json:"tool"`
	State   toolcontract.State   `json:"state"`
	Issues  []toolcontract.Issue `json:"issues"`
	Updates toolcontract.Updates `json:"updates"`
	Wrote   []toolcontract.Wrote `json:"wrote,omitempty"`
	statusReport
}

// NewStatusCommand returns pmg status. It reads only local state: it reads no
// keychain, makes no network call and writes nothing outside the state and
// cache folders of pmg. The exit code follows the state.
func NewStatusCommand() *cobra.Command {
	var output *contract.Format
	cmd := &cobra.Command{
		Use:          "status",
		Short:        "Show whether PMG protects this account, from local state only",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		Annotations:  map[string]string{readOnlyAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg := config.Get()
			bundle := readMalysisBundleInfo(cfg)
			results := runCoreChecks(cfg, bundle, true)
			status := buildToolStatus(cfg, results, bundle)

			if output.JSON() {
				if err := contract.Write(cmd.OutOrStdout(), status); err != nil {
					return err
				}
			} else if err := printStatus(cmd.OutOrStdout(), status, results); err != nil {
				return err
			}
			return contract.Exit(cmd, status.State.ExitCode())
		},
	}
	output = contract.AddOutputFlag(cmd)
	return cmd
}

func buildToolStatus(cfg *config.RuntimeConfig, results []doctor.CheckResult, bundle *malysisBundleInfo) toolStatus {
	report := buildStatusReport(cfg, results, bundle, true)
	status := toolStatus{
		Schema:       toolcontract.ReportSchema,
		Tool:         contract.Tool,
		Issues:       []toolcontract.Issue{},
		Updates:      toolcontract.Updates{SelfUpdate: toolcontract.SelfUpdateOn},
		statusReport: report,
	}

	if updatecheck.Gate(cfg, updatecheck.OSEnv()) != "" {
		status.Updates.SelfUpdate = toolcontract.SelfUpdateOff
	}
	if warning := cfg.ManagedConfigWarning(); warning != "" {
		status.Issues = append(status.Issues, toolcontract.Issue{Code: issueManagedConfigIgnored, Detail: warning})
	}
	if err := cfg.IgnoredConfigError(); err != nil {
		status.Issues = append(status.Issues, toolcontract.Issue{Code: issueConfigIgnored, Detail: err.Error()})
	}

	unreadable := false
	for _, scope := range []toolcontract.Scope{toolcontract.ScopeUser, toolcontract.ScopeSystem} {
		entries, err := footprint(scope)
		if err != nil {
			log.Warnf("failed to list the %s setup of pmg: %v", scope, err)
			status.Issues = append(status.Issues, toolcontract.Issue{Code: issueSetupUnreadable, Detail: err.Error()})
			unreadable = true
		}
		status.Wrote = append(status.Wrote, entries...)
	}

	status.State = contractState(report.Health, len(status.Wrote) > 0)
	// not_set_up says that no setup is present. A setup that pmg could not
	// read is not that.
	if unreadable && status.State == toolcontract.StateNotSetUp {
		status.State = toolcontract.StateBroken
	}
	return status
}

// contractState maps the health of pmg to the state of the contract. A
// machine with no entry of a setup is not set up, whatever the checks say.
func contractState(h health, setUp bool) toolcontract.State {
	if !setUp {
		return toolcontract.StateNotSetUp
	}
	switch h {
	case healthProtected:
		return toolcontract.StateOK
	case healthDegraded:
		return toolcontract.StateDegraded
	default:
		return toolcontract.StateBroken
	}
}

func printStatus(out io.Writer, status toolStatus, results []doctor.CheckResult) error {
	if _, err := fmt.Fprintf(out, "PMG status: %s\n", status.State); err != nil {
		return err
	}
	for _, issue := range status.Issues {
		if _, err := fmt.Fprintf(out, "Issue %s: %s\n", issue.Code, issue.Detail); err != nil {
			return err
		}
	}
	printResults(results)
	return nil
}
