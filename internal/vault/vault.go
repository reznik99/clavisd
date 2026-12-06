// Package vault holds the keys for secret encryption, certificate signing and the audit log.
package vault

import (
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/reznik99/clavisd/internal/crypto"
)

var (
	ErrLocked     = errors.New("database locked")
	ErrUnwrapDBEK = errors.New("could not unwrap the database encryption key")
)

// Vault owns the unlocked database keys. Its zero value is locked.
type Vault struct {
	active    atomic.Pointer[keys]
	refreshMu sync.Mutex
}

type keys struct {
	dbek     []byte
	auditKey []byte
	ca       *crypto.CA
}

// Create generates the DBEK and returns the CA certificate and sealed CA key for storage.
func (vault *Vault) Create() ([]byte, []byte, error) {
	dbek, err := crypto.RandomBytes(crypto.KeySize)
	if err != nil {
		return nil, nil, fmt.Errorf("generate DBEK: %w", err)
	}
	caCert, caPrivateKey, err := crypto.GenerateCA()
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA: %w", err)
	}
	sealedCAKey, err := crypto.Seal(dbek, caPrivateKey, []byte(crypto.CAKeyAAD))
	if err != nil {
		return nil, nil, fmt.Errorf("seal CA key: %w", err)
	}
	return caCert, sealedCAKey, vault.open(dbek, caCert, caPrivateKey)
}

// Unlocked reports whether the vault has loaded the database keys.
func (vault *Vault) Unlocked() bool { return vault.active.Load() != nil }

// Unlock opens the database keys with an enrolled slot.
func (vault *Vault) Unlock(wrappingKey, wrappedDBEK, caCert, sealedCAKey []byte) error {
	dbek, err := crypto.Open(wrappingKey, wrappedDBEK, []byte(crypto.DBEKAAD))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnwrapDBEK, err)
	}
	caPrivateKey, err := crypto.Open(dbek, sealedCAKey, []byte(crypto.CAKeyAAD))
	if err != nil {
		return err
	}
	defer clear(caPrivateKey)
	return vault.open(dbek, caCert, caPrivateKey)
}

// Lock waits for an active refresh to finish before dropping the database keys.
func (vault *Vault) Lock() {
	vault.refreshMu.Lock()
	defer vault.refreshMu.Unlock()
	vault.active.Store(nil)
}

// BeginRefresh reserves the vault for one token refresh. Defer EndRefresh after this call.
func (vault *Vault) BeginRefresh() { vault.refreshMu.Lock() }

// EndRefresh lets the vault lock or another refresh start.
func (vault *Vault) EndRefresh() { vault.refreshMu.Unlock() }

func (vault *Vault) open(dbek, caCert, caPrivateKey []byte) error {
	ca, err := crypto.ParseCA(caCert, caPrivateKey)
	if err != nil {
		return err
	}
	auditKey, err := crypto.SubKey(dbek, "audit")
	if err != nil {
		return err
	}
	vault.active.Store(&keys{dbek: dbek, auditKey: auditKey, ca: ca})
	return nil
}

// WrapDBEK encrypts the database key with the new slot's wrapping key.
func (vault *Vault) WrapDBEK(wrappingKey []byte) ([]byte, error) {
	activeKeys := vault.active.Load()
	if activeKeys == nil {
		return nil, ErrLocked
	}
	return crypto.Seal(wrappingKey, activeKeys.dbek, []byte(crypto.DBEKAAD))
}

// EncryptSecret encrypts the value with the DBEK and binds it to the supplied associated data.
func (vault *Vault) EncryptSecret(value, aad []byte) ([]byte, error) {
	activeKeys := vault.active.Load()
	if activeKeys == nil {
		return nil, ErrLocked
	}
	return crypto.Seal(activeKeys.dbek, value, aad)
}

// DecryptSecret opens a secret using the same associated data supplied at encryption.
func (vault *Vault) DecryptSecret(sealed, aad []byte) ([]byte, error) {
	activeKeys := vault.active.Load()
	if activeKeys == nil {
		return nil, ErrLocked
	}
	return crypto.Open(activeKeys.dbek, sealed, aad)
}

// SignCertificate returns the host's cached TLS certificate or signs one with the Clavis CA.
func (vault *Vault) SignCertificate(host string) (*tls.Certificate, error) {
	activeKeys := vault.active.Load()
	if activeKeys == nil {
		return nil, ErrLocked
	}
	return crypto.IssueCertificate(activeKeys.ca, host)
}

// SignAuditLog computes the MAC that links the entry to the previous audit record.
func (vault *Vault) SignAuditLog(previousMAC, entry []byte) ([]byte, error) {
	activeKeys := vault.active.Load()
	if activeKeys == nil {
		return nil, ErrLocked
	}
	return crypto.ChainMAC(activeKeys.auditKey, previousMAC, entry), nil
}
