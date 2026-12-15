package cloud

import (
	"fmt"
	"os"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/ui"
	"github.com/spf13/cobra"
)

var loginFromEnv bool

func newLoginCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Store SafeDep Cloud credentials in the key storage of the user cloud file",
		RunE:  runLogin,
	}

	cmd.Flags().BoolVar(&loginFromEnv, "from-env", false,
		"Read credentials from SAFEDEP_API_KEY and SAFEDEP_TENANT_ID environment variables")

	return cmd
}

func runLogin(cmd *cobra.Command, args []string) error {
	var tenantID, apiKey string

	if loginFromEnv {
		resolver, err := cloud.NewEnvCredentialResolver()
		if err != nil {
			ui.ErrorExit(usefulerror.NewUsefulError().
				Wrap(err).
				WithCode(errcodes.Lifecycle).
				WithHumanError("Failed to create environment credential resolver"))
		}

		creds, err := resolver.Resolve()
		if err != nil {
			ui.ErrorExit(usefulerror.NewUsefulError().
				Wrap(err).
				WithCode(errcodes.InvalidArgument).
				WithHumanError("Failed to resolve credentials from environment").
				WithHelp("Set SAFEDEP_API_KEY and SAFEDEP_TENANT_ID environment variables"))
		}

		apiKey, err = creds.GetAPIKey()
		if err != nil || apiKey == "" {
			ui.ErrorExit(usefulerror.NewUsefulError().
				WithCode(errcodes.InvalidArgument).
				WithHumanError("SAFEDEP_API_KEY environment variable is not set"))
		}

		tenantID, err = creds.GetTenantDomain()
		if err != nil || tenantID == "" {
			ui.ErrorExit(usefulerror.NewUsefulError().
				WithCode(errcodes.InvalidArgument).
				WithHumanError("SAFEDEP_TENANT_ID environment variable is not set"))
		}
	} else {
		if warning := envCredentialWarning(); warning != "" {
			ui.ShowWarning(warning)
		}

		var err error
		tenantID, err = ui.PromptInput("Tenant ID: ")
		if err != nil {
			ui.ErrorExit(usefulerror.NewUsefulError().
				Wrap(err).
				WithCode(errcodes.Lifecycle).
				WithHumanError("Failed to read Tenant ID"))
		}

		if tenantID == "" {
			ui.ErrorExit(usefulerror.NewUsefulError().
				WithCode(errcodes.InvalidArgument).
				WithHumanError("Tenant ID cannot be empty"))
		}

		apiKey, err = ui.PromptSecret("API Key: ")
		if err != nil {
			ui.ErrorExit(usefulerror.NewUsefulError().
				Wrap(err).
				WithCode(errcodes.Lifecycle).
				WithHumanError("Failed to read API Key"))
		}

		if apiKey == "" {
			ui.ErrorExit(usefulerror.NewUsefulError().
				WithCode(errcodes.InvalidArgument).
				WithHumanError("API Key cannot be empty"))
		}
	}

	message, err := saveLogin(apiKey, tenantID)
	if err != nil {
		ui.ErrorExit(err)
	}

	ui.Successf("%s", message)
	return nil
}

// envCredentialWarning returns a warning when a credential variable is set.
// pmg reads the environment before the saved login, so the login that the
// user saves now does not apply while the variable is set.
func envCredentialWarning() string {
	if os.Getenv("SAFEDEP_API_KEY") == "" && os.Getenv("SAFEDEP_TENANT_ID") == "" {
		return ""
	}
	return "SAFEDEP_API_KEY or SAFEDEP_TENANT_ID is set. pmg reads these variables before the saved login. " +
		"Unset them to use the login that you save now."
}

// saveLogin saves the API key in the key storage that the user cloud file
// names. It returns the message for the user, which names a plaintext key
// file.
func saveLogin(apiKey, tenantID string) (string, error) {
	store, err := cloudauth.NewCredentialStore()
	if err != nil {
		return "", credentialStoreError(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Warnf("failed to close credential store: %v", err)
		}
	}()

	if err := store.SaveAPIKeyCredential(apiKey, tenantID); err != nil {
		return "", usefulerror.NewUsefulError().
			Wrap(err).
			WithCode(errcodes.Lifecycle).
			WithHumanError("Failed to save credentials").
			WithHelp(noKeychainHelp())
	}

	storage, err := cloud.ReadKeyStorage()
	if err != nil {
		return "", credentialStoreError(cloudauth.InvalidUserCloudFileError(err))
	}
	if storage == cloud.KeyStorageFile {
		return "Credentials saved in the plaintext key file. " + cloudauth.UserCloudFileName() + " sets cloud.key_storage to file", nil
	}
	return "Credentials saved in the OS keychain", nil
}

// noKeychainHelp names the key file for a system with no OS keychain.
func noKeychainHelp() string {
	return fmt.Sprintf("If your system has no OS keychain, set cloud.key_storage to %q in %s. "+
		"pmg then keeps the API key in a plaintext key file", cloud.KeyStorageFile, cloudauth.UserCloudFileName())
}

// credentialStoreError keeps the usefulerror of an invalid user cloud file,
// which names the file to fix.
func credentialStoreError(err error) error {
	if usefulErr, ok := usefulerror.AsUsefulError(err); ok && usefulErr.Code() == errcodes.InvalidUserCloudFile {
		return usefulErr
	}
	return usefulerror.NewUsefulError().
		Wrap(err).
		WithCode(errcodes.Lifecycle).
		WithHumanError("Failed to initialize credential store").
		WithHelp(noKeychainHelp())
}
