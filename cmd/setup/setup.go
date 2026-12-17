package setup

import (
	"errors"
	"fmt"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/alias"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/contract"
	"github.com/safedep/pmg/internal/platform"
	"github.com/safedep/pmg/internal/shim"
	"github.com/safedep/pmg/internal/ui"
	"github.com/safedep/pmg/internal/version"
	"github.com/spf13/cobra"
)

func NewSetupCommand() *cobra.Command {
	setupCmd := &cobra.Command{
		Use:   "setup",
		Short: "Manage PMG shell integration (aliases and shims)",
		Long:  "Setup and manage PMG config, shell aliases and PATH shims that allow you to use package manager commands with security guardrails.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}

	setupCmd.AddCommand(NewInstallCommand())
	setupCmd.AddCommand(NewRemoveCommand())
	setupCmd.AddCommand(NewInfoCommand())
	setupCmd.AddCommand(NewDoctorCommand())
	setupCmd.AddCommand(NewCertCommand())
	setupCmd.AddCommand(NewCacheCommand())

	return setupCmd
}

func NewInstallCommand() *cobra.Command {
	var system bool
	var output *contract.Format
	cmd := &cobra.Command{
		Use:          "install",
		Annotations:  map[string]string{setupReportAnnotation: "true"},
		Short:        "Setup PMG config, aliases, and shims for package managers (npm, pnpm, pip, and more)",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// The Windows installer runs the system install as SYSTEM inside
			// its transaction. A detached sync child would hold the binary the
			// installer may still roll back.
			if system {
				audit.SuppressBackgroundSync()
			}
			if output.JSON() {
				return writeSetupReport(cmd, system, func() error { return install(system) })
			}
			fmt.Print(ui.GeneratePMGBanner(version.Version, version.Commit))
			return install(system)
		},
	}
	cmd.Flags().BoolVar(&system, "system", false, "Install system-wide for all users (Linux as root, Windows as administrator)")
	output = contract.AddOutputFlag(cmd)
	return cmd
}

// writeSetupReport runs action and prints its report as the only document on
// stdout. The exit code follows the result of the report.
func writeSetupReport(cmd *cobra.Command, system bool, action func() error) error {
	// A caller that reads the report waits for the end of the process. A
	// detached sync child must not outlive it.
	audit.SuppressBackgroundSync()

	var report toolcontract.Report
	contract.WithMessagesOnStderr(func() { report = reportSetup(setupScope(system), action) })
	if err := contract.Write(cmd.OutOrStdout(), report); err != nil {
		return err
	}
	return contract.Exit(cmd, report.Result.ExitCode())
}

// setupReportAnnotation marks a setup command that prints a report under
// -o json.
const setupReportAnnotation = "pmg.setup-report"

// ExitBeforeRun ends cmd with err when the root fails before cmd runs. A
// setup command under -o json still prints its report, so its reader gets
// one document. The message goes to stderr.
func ExitBeforeRun(cmd *cobra.Command, err error) {
	code := 1
	if WritesReport(cmd) && contract.JSONRequested(cmd) {
		system := cmd.Flags().Lookup("system")
		report := reportSetup(setupScope(system != nil && system.Value.String() == "true"), func() error { return err })
		if werr := contract.Write(cmd.OutOrStdout(), report); werr != nil {
			log.Warnf("failed to write the setup report: %v", werr)
		}
		code = report.Result.ExitCode()
	}
	ui.ErrorExitWithCode(err, code)
}

// WritesReport reports whether cmd is a setup command that changes the
// machine and prints a report under -o json.
func WritesReport(cmd *cobra.Command) bool {
	return cmd.Annotations[setupReportAnnotation] == "true"
}

func setupScope(system bool) toolcontract.Scope {
	if system {
		return toolcontract.ScopeSystem
	}
	return toolcontract.ScopeUser
}

func install(system bool) error {
	if system {
		return installSystem()
	}

	if platform.IsPrivileged() {
		fmt.Printf("%s %s\n", ui.Colors.Yellow("⚠"),
			"An elevated run without --system does not protect other users. Use `pmg setup install --system` so all users are covered.")
	}

	if err := config.WriteTemplateConfig(); err != nil {
		return fmt.Errorf("failed to write template config: %w", err)
	}

	if config.Get().IsManaged() {
		fmt.Printf("%s %s\n", ui.Colors.Dim("ℹ"),
			fmt.Sprintf("Using globally managed config: %s", config.Get().ConfigFilePath()))
	}

	// Where PMG installs no shell alias, the .cmd shims on PATH are the whole
	// interception layer.
	var aliasPath string
	if platform.Supports(platform.ShellAliases) {
		cfg := alias.DefaultConfig()
		rcFileManager, err := alias.NewDefaultRcFileManager(config.Get().ConfigDir(), cfg.RcFileName)
		if err != nil {
			return fmt.Errorf("failed to create alias manager: %w", err)
		}

		aliasManager := alias.New(cfg, rcFileManager)
		if err := aliasManager.Install(); err != nil {
			return fmt.Errorf("failed to install aliases: %w", err)
		}
		aliasPath = aliasManager.GetRcPath()
	}

	shimMgr, err := shim.NewDefaultShimManager()
	if err != nil {
		return fmt.Errorf("failed to create shim manager: %w", err)
	}

	if err := shimMgr.Install(); err != nil {
		return fmt.Errorf("failed to install shims: %w", err)
	}

	ui.PrintSetupInstallCmdInfo(aliasPath, shimMgr.GetBinDir(), config.Get().ConfigDir())
	warnShadowedManagers(shimMgr.GetBinDir())
	return nil
}

func installSystem() error {
	if err := requireSystemInstallSupported(); err != nil {
		return err
	}

	shimMgr, err := shim.NewSystemShimManager()
	if err != nil {
		return fmt.Errorf("failed to create system shim manager: %w", err)
	}

	// Shims/profile first so a failed config write does not leave a managed
	// config active without interception.
	if err := shimMgr.Install(); err != nil {
		return fmt.Errorf("failed to install system shims: %w", err)
	}
	moved, err := config.PrepareSystemConfigDir()
	if moved != "" && err != nil {
		ui.ShowWarning(fmt.Sprintf("Another account controlled the folder of the managed config, so PMG moved it to %s. "+
			"PMG could not finish preparing the new folders. Check the files in the moved folder, such as cloud.yml and endpoint-id", moved))
	}
	if err != nil {
		return fmt.Errorf("failed to prepare the system config directory: %w", err)
	}
	if moved != "" {
		ui.ShowWarning(fmt.Sprintf("Another account controlled the folder of the managed config, so PMG moved it to %s and created a new one. "+
			"Check the files that an administrator put there, such as cloud.yml and endpoint-id, and copy them back", moved))
	}
	if err := config.WriteSystemTemplateConfig(); err != nil {
		return fmt.Errorf("failed to write system config: %w", err)
	}

	ui.PrintSetupSystemInstallCmdInfo(ui.SystemInstallSummary{
		ShimBinDir:  shimMgr.GetBinDir(),
		ConfigDir:   config.SystemConfigDir(),
		ProfilePath: shim.SystemProfilePath(),
		MachinePath: platform.Supports(platform.MachineWidePath),
	})
	return nil
}

func NewRemoveCommand() *cobra.Command {
	var (
		removeConfig bool
		system       bool
		output       *contract.Format
	)
	cmd := &cobra.Command{
		Use:          "remove",
		Annotations:  map[string]string{setupReportAnnotation: "true"},
		Short:        "Removes pmg aliases and shims from the user's shell config.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			audit.SuppressBackgroundSync()
			if output.JSON() {
				return writeSetupReport(cmd, system, func() error { return remove(system, removeConfig) })
			}
			fmt.Print(ui.GeneratePMGBanner(version.Version, version.Commit))
			return remove(system, removeConfig)
		},
	}

	cmd.Flags().BoolVar(&removeConfig, "config-file", false, "Remove the config file")
	cmd.Flags().BoolVar(&system, "system", false, "Remove system-wide install (Linux as root, Windows as administrator)")
	output = contract.AddOutputFlag(cmd)
	return cmd
}

func remove(system, removeConfig bool) error {
	if system {
		return removeSystem(removeConfig)
	}

	// Best-effort: attempt every cleanup step so one failure does not strand the
	// other artifacts and force a rerun.
	var errs []error
	if removeConfig {
		// Only ever remove the per-user file; the globally managed
		// config is not ours to delete from a per-user uninstall.
		if err := config.RemoveUserConfigFile(); err != nil {
			errs = append(errs, err)
		}
	}

	if platform.Supports(platform.ShellAliases) {
		cfg := alias.DefaultConfig()
		rcFileManager, err := alias.NewDefaultRcFileManager(config.Get().ConfigDir(), cfg.RcFileName)
		if err != nil {
			errs = append(errs, err)
		} else if err := alias.New(cfg, rcFileManager).Remove(); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove aliases: %w", err))
		}
	}

	shimMgr, err := shim.NewDefaultShimManager()
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to create shim manager: %w", err))
	} else if err := shimMgr.Remove(); err != nil {
		errs = append(errs, fmt.Errorf("failed to remove shims: %w", err))
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	fmt.Printf("%s %s\n", ui.Colors.Green("✓"), "PMG aliases and shims removed. Restart your terminal for changes to take effect")
	return nil
}

func removeSystem(removeConfig bool) error {
	if err := requireSystemInstallSupported(); err != nil {
		return err
	}

	shimMgr, err := shim.NewSystemShimManager()
	if err != nil {
		return fmt.Errorf("failed to create system shim manager: %w", err)
	}

	// Best-effort: attempt config removal even if shim removal fails, so one
	// failed step does not strand the other artifact and force a rerun. Shims
	// are removed first so interception stops before the managed config goes.
	var errs []error
	if err := shimMgr.Remove(); err != nil {
		errs = append(errs, fmt.Errorf("failed to remove system shims: %w", err))
	}
	if removeConfig {
		if err := config.RemoveSystemConfigFile(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	fmt.Printf("%s %s\n", ui.Colors.Green("✓"), "PMG system install removed")
	return nil
}

func requireSystemInstallSupported() error {
	if !platform.Supports(platform.SystemInstall) {
		return usefulerror.NewUsefulError().
			WithCode(errcodes.UnsupportedPlatform).
			WithHumanError("system install is only supported on Linux and Windows").
			WithHelp("Use `pmg setup install` without --system for per-user setup").
			Wrap(errors.New("unsupported platform for --system"))
	}
	return platform.RequirePrivilege("pmg setup install --system")
}
