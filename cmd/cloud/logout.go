package cloud

import (
	"strings"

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
	message, err := clearLogin()
	if err != nil {
		ui.ErrorExit(err)
	}

	ui.Successf("%s", message)
	return nil
}

func clearLogin() (string, error) {
	cleared, err := cloudauth.ClearLogin()
	if usefulErr, ok := usefulerror.AsUsefulError(err); ok {
		return "", usefulErr
	}
	if err != nil {
		return "", usefulerror.NewUsefulError().
			Wrap(err).
			WithCode(errcodes.Lifecycle).
			WithHumanError("Failed to clear credentials")
	}
	return "Credentials cleared from " + strings.Join(cleared, " and "), nil
}
