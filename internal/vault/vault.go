// Package vault holds the keys for secret encryption, certificate signing and the audit log.
package vault

import (
	"crypto/tls"
	"errors"
	"fmt"
	"sync"

	"github.com/reznik99/clavisd/internal/crypto"
)

var (
	ErrLocked     = errors.New("database locked")
	ErrUnwrapDBEK = errors.New("could not unwrap the database encryption key")
)

// Vault owns the unlocked database keys. Its zero value is locked.
type Vault struct {
	refreshMu sync.Mutex   // Serializes OAuth refreshes, including the token save.
	keysMu    sync.RWMutex // Allows concurrent key use and exclusive key replacement or wiping.
	dbek      []byte       // Encrypts stored secrets and the CA private key.
	auditKey  []byte       // Authenticates each audit entry and links it to the previous entry.
	ca        *crypto.CA   // Signs and caches host certificates for the proxy.
}

// Create generates the DBEK and returns the CA certificate and sealed CA key for storage.
func (vault *Vault) Create() (caCert, sealedCAKey []byte, err error) {
	dbek, err := crypto.RandomBytes(crypto.KeySize)
	if err != nil {
		return nil, nil, fmt.Errorf("generate DBEK: %w", err)
	}
	defer wipeKeyOnError(dbek, &err)
	caCert, caPrivateKey, err := crypto.GenerateCA()
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA: %w", err)
	}
	defer clear(caPrivateKey)
	sealedCAKey, err = crypto.Seal(dbek, caPrivateKey, []byte(crypto.CAKeyAAD))
	if err != nil {
		return nil, nil, fmt.Errorf("seal CA key: %w", err)
	}
	return caCert, sealedCAKey, vault.open(dbek, caCert, caPrivateKey)
}

// Unlocked reports whether the vault has loaded the database keys.
func (vault *Vault) Unlocked() bool {
	vault.keysMu.RLock()
	defer vault.keysMu.RUnlock()
	return vault.dbek != nil
}

// Unlock opens the database keys with an enrolled slot.
func (vault *Vault) Unlock(wrappingKey, wrappedDBEK, caCert, sealedCAKey []byte) (err error) {
	dbek, err := crypto.Open(wrappingKey, wrappedDBEK, []byte(crypto.DBEKAAD))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnwrapDBEK, err)
	}
	defer wipeKeyOnError(dbek, &err)
	caPrivateKey, err := crypto.Open(dbek, sealedCAKey, []byte(crypto.CAKeyAAD))
	if err != nil {
		return err
	}
	defer clear(caPrivateKey)
	return vault.open(dbek, caCert, caPrivateKey)
}

// Lock waits for any active OAuth refresh and key use to finish, then wipes the DBEK and audit key.
func (vault *Vault) Lock() {
	vault.refreshMu.Lock()
	defer vault.refreshMu.Unlock()
	vault.replaceKeys(nil, nil, nil)
}

// BeginRefresh reserves the vault for one token refresh. Defer EndRefresh after this call.
func (vault *Vault) BeginRefresh() { vault.refreshMu.Lock() }

// EndRefresh lets the vault lock or another refresh start.
func (vault *Vault) EndRefresh() { vault.refreshMu.Unlock() }

func wipeKeyOnError(dbek []byte, err *error) {
	if *err != nil {
		clear(dbek)
	}
}

func (vault *Vault) open(dbek, caCert, caPrivateKey []byte) error {
	ca, err := crypto.ParseCA(caCert, caPrivateKey)
	if err != nil {
		return err
	}
	auditKey, err := crypto.SubKey(dbek, "audit")
	if err != nil {
		return err
	}
	vault.replaceKeys(dbek, auditKey, ca)
	return nil
}

// replaceKeys wipes the previous buffers before releasing them.
func (vault *Vault) replaceKeys(dbek, auditKey []byte, ca *crypto.CA) {
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	clear(vault.dbek)
	clear(vault.auditKey)
	vault.dbek = dbek
	vault.auditKey = auditKey
	vault.ca = ca
}

// WrapDBEK encrypts the database key with the new slot's wrapping key.
func (vault *Vault) WrapDBEK(wrappingKey []byte) ([]byte, error) {
	vault.keysMu.RLock()
	defer vault.keysMu.RUnlock()
	if vault.dbek == nil {
		return nil, ErrLocked
	}
	return crypto.Seal(wrappingKey, vault.dbek, []byte(crypto.DBEKAAD))
}

// EncryptSecret encrypts the value with the DBEK and binds it to the supplied associated data.
func (vault *Vault) EncryptSecret(value, aad []byte) ([]byte, error) {
	vault.keysMu.RLock()
	defer vault.keysMu.RUnlock()
	if vault.dbek == nil {
		return nil, ErrLocked
	}
	return crypto.Seal(vault.dbek, value, aad)
}

// DecryptSecret opens a secret using the same associated data supplied at encryption.
func (vault *Vault) DecryptSecret(sealed, aad []byte) ([]byte, error) {
	vault.keysMu.RLock()
	defer vault.keysMu.RUnlock()
	if vault.dbek == nil {
		return nil, ErrLocked
	}
	return crypto.Open(vault.dbek, sealed, aad)
}

// SignCertificate returns the host's cached TLS certificate or signs one with the Clavis CA.
func (vault *Vault) SignCertificate(host string) (*tls.Certificate, error) {
	vault.keysMu.RLock()
	defer vault.keysMu.RUnlock()
	if vault.dbek == nil {
		return nil, ErrLocked
	}
	return crypto.IssueCertificate(vault.ca, host)
}

// SignAuditLog computes the MAC that links the entry to the previous audit record.
func (vault *Vault) SignAuditLog(previousMAC, entry []byte) ([]byte, error) {
	vault.keysMu.RLock()
	defer vault.keysMu.RUnlock()
	if vault.dbek == nil {
		return nil, ErrLocked
	}
	return crypto.ChainMAC(vault.auditKey, previousMAC, entry), nil
}
