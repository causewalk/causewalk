package connection

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"

	"github.com/causewalk/causewalk/internal/model"
)

// keyringService is the service name of every Causewalk entry in the OS
// keyring (macOS Keychain, Secret Service on Linux).
const keyringService = "causewalk"

// ErrSecretNotFound means the keyring has no entry of that name.
var ErrSecretNotFound = errors.New("secret not found in keyring")

// Secrets reads, stores and deletes named secrets (database passwords). It
// lives here because it reaches outside the process: on macOS the keychain is
// read through /usr/bin/security, on Linux over D-Bus.
type Secrets interface {
	Get(name string) (string, error)
	Set(name, value string) error
	Delete(name string) error
}

// OSKeyring is the operating system's keyring.
type OSKeyring struct{}

// Get implements Secrets.
func (OSKeyring) Get(name string) (string, error) {
	if err := model.ValidateName("secret", name); err != nil {
		return "", err
	}
	v, err := keyring.Get(keyringService, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", fmt.Errorf("%w: %s (store it with `causewalk secret set %s`)", ErrSecretNotFound, name, name)
	}
	if err != nil {
		return "", fmt.Errorf("read secret %s from the OS keyring: %w", name, err)
	}
	return v, nil
}

// Set implements Secrets.
func (OSKeyring) Set(name, value string) error {
	if err := model.ValidateName("secret", name); err != nil {
		return err
	}
	if err := keyring.Set(keyringService, name, value); err != nil {
		return fmt.Errorf("store secret %s in the OS keyring: %w", name, err)
	}
	return nil
}

// Delete implements Secrets.
func (OSKeyring) Delete(name string) error {
	if err := model.ValidateName("secret", name); err != nil {
		return err
	}
	err := keyring.Delete(keyringService, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("%w: %s", ErrSecretNotFound, name)
	}
	if err != nil {
		return fmt.Errorf("delete secret %s from the OS keyring: %w", name, err)
	}
	return nil
}

// MemorySecrets is an in-memory Secrets for tests.
type MemorySecrets map[string]string

// Get implements Secrets.
func (m MemorySecrets) Get(name string) (string, error) {
	v, ok := m[name]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrSecretNotFound, name)
	}
	return v, nil
}

// Set implements Secrets.
func (m MemorySecrets) Set(name, value string) error { m[name] = value; return nil }

// Delete implements Secrets.
func (m MemorySecrets) Delete(name string) error {
	if _, ok := m[name]; !ok {
		return fmt.Errorf("%w: %s", ErrSecretNotFound, name)
	}
	delete(m, name)
	return nil
}
