package cloud

import (
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/ui"
	"github.com/spf13/cobra"
)

func newLogoutCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Clear stored SafeDep Cloud credentials",
		RunE:  runLogout,
	}
}

func runLogout(cmd *cobra.Command, args []string) error {
	if err := clearLogin(); err != nil {
		ui.ErrorExit(err)
	}

	ui.Successf("Credentials cleared")
	return nil
}

func clearLogin() error {
	store, err := cloudauth.NewCredentialStore()
	if err != nil {
		return credentialStoreError(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Warnf("failed to close credential store: %v", err)
		}
	}()

	if err := store.Clear(); err != nil {
		return usefulerror.NewUsefulError().
			Wrap(err).
			WithCode(errcodes.Lifecycle).
			WithHumanError("Failed to clear credentials")
	}
	return nil
}
