package cloudauth

import (
	"errors"
	"fmt"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/keychain"
	"github.com/safedep/dry/log"
)

const (
	osKeychainStorage = "the OS keychain"
	keyFileStorage    = "the plaintext key file"
)

// ClearLogin clears the login of the SAFEDEP_PROFILE keychain profile from
// the OS keychain and from the plaintext key file. A user who changes
// cloud.key_storage after a login keeps the key in the storage that pmg no
// longer reads, so pmg clears both. It returns the storages that it cleared.
// It skips an OS keychain that the machine does not have.
func ClearLogin() ([]string, error) {
	if _, err := cloud.ReadKeyStorage(); errors.Is(err, cloud.ErrInvalidUserCloudFile) {
		return nil, InvalidUserCloudFileError(err)
	}

	var cleared []string
	for _, storage := range []struct {
		name   string
		config keychain.Config
	}{
		{name: osKeychainStorage, config: keychain.Config{AppName: cloud.DefaultAppName}},
		{name: keyFileStorage, config: keychain.Config{AppName: cloud.DefaultAppName, InsecureFileOnly: true}},
	} {
		kc, err := keychain.New(storage.config)
		if err != nil && storage.name == osKeychainStorage {
			log.Debugf("skip the OS keychain at logout: %v", err)
			continue
		}
		if err != nil {
			return cleared, fmt.Errorf("open %s: %w", storage.name, err)
		}
		if err := clearProfile(kc); err != nil {
			return cleared, fmt.Errorf("clear %s: %w", storage.name, err)
		}
		cleared = append(cleared, storage.name)
	}
	return cleared, nil
}

func clearProfile(kc keychain.Keychain) error {
	defer func() {
		if err := kc.Close(); err != nil {
			log.Warnf("failed to close the keychain: %v", err)
		}
	}()
	store, err := cloud.NewKeychainCredentialStore(
		cloud.WithProfile(cloud.ResolveProfile("")),
		cloud.WithKeychainHandle(kc))
	if err != nil {
		return err
	}
	return store.Clear()
}
