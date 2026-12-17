package version

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/contract"
	"github.com/safedep/pmg/internal/ui"
	"github.com/safedep/pmg/internal/updatecheck"
	"github.com/safedep/pmg/internal/version"
	"github.com/spf13/cobra"
)

func NewVersionCommand() *cobra.Command {
	var check, asJSON bool
	var output *contract.Format

	cmd := &cobra.Command{
		Use:   "version",
		Short: "Show version and build information",
		RunE: func(cmd *cobra.Command, args []string) error {
			// The version document of the tool contract holds build facts
			// only. It reads no saved update answer and makes no network call.
			if output.JSON() {
				return contract.Write(cmd.OutOrStdout(), contract.Version())
			}

			report, err := updateReport(cmd, check)
			if err != nil {
				ui.ErrorExit(err)
			}
			if asJSON {
				return writeJSON(os.Stdout, report)
			}

			fmt.Print(ui.GeneratePMGBanner(version.Version, version.Commit))
			if _, err := fmt.Fprintf(os.Stdout, "Version: %s\n", version.Version); err != nil {
				log.Warnf("failed to write version line: %v", err)
			}
			if _, err := fmt.Fprintf(os.Stdout, "CommitSHA: %s\n", version.Commit); err != nil {
				log.Warnf("failed to write commit line: %v", err)
			}
			if line := updateLine(report); line != "" {
				if _, err := fmt.Fprintln(os.Stdout, line); err != nil {
					log.Warnf("failed to write update line: %v", err)
				}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&check, "check", false, "Ask GitHub for the latest pmg release now")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the version and update status as JSON")
	output = contract.AddOutputFlag(cmd)
	return cmd
}

// updateReport reads the saved answer, or asks GitHub when the user passes
// --check. --check overrides the config and CI opt-outs because the user asked
// for it. A managed endpoint gets its updates from its organization, so it
// never checks.
func updateReport(cmd *cobra.Command, check bool) (updatecheck.Report, error) {
	cfg := config.Get()
	off := updatecheck.Gate(cfg, updatecheck.OSEnv())
	if off == updatecheck.OffManaged || (off != "" && !check) {
		return updatecheck.OffReport(version.Version, off), nil
	}

	checker, err := updatecheck.New(cfg, version.Version)
	if err != nil {
		return updatecheck.Report{}, err
	}
	if !check {
		return checker.Saved(), nil
	}

	report, err := checker.Live(cmd.Context())
	if err != nil {
		return report, usefulerror.NewUsefulError().
			WithCode(errcodes.Network).
			WithHumanError(fmt.Sprintf("PMG could not get the latest release from GitHub (%v)", err)).
			WithHelp("Check the network access to api.github.com and try again. GitHub allows 60 requests each hour from one address.").
			Wrap(err)
	}
	return report, nil
}

func updateLine(report updatecheck.Report) string {
	switch {
	case report.OffReason == updatecheck.OffManaged:
		return "Updates: managed by your organization"
	case report.UpdateCheck == "off":
		return fmt.Sprintf("Update check: %s", report.OffReason)
	case report.Latest == "":
		return "Latest: unknown. Run pmg version --check"
	case !report.UpdateAvailable:
		return fmt.Sprintf("Latest: %s (up to date)", ui.RemoveControlChars(report.Latest))
	case report.UpgradeCommand != "":
		return fmt.Sprintf("Latest: %s (update available). Run: %s", ui.RemoveControlChars(report.Latest), report.UpgradeCommand)
	default:
		return fmt.Sprintf("Latest: %s (update available). Release notes: %s",
			ui.RemoveControlChars(report.Latest), ui.RemoveControlChars(report.ReleaseURL))
	}
}

func writeJSON(w io.Writer, report updatecheck.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return fmt.Errorf("write the version report: %w", err)
	}
	return nil
}
