// Package vault holds the keys for secret encryption, certificate signing and the audit log.
package vault

import (
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/reznik99/clavisd/internal/crypto"
)

var (
	ErrLocked     = errors.New("database locked")
	ErrUnwrapDBEK = errors.New("could not unwrap the database encryption key")
)

// Vault owns the unlocked database keys. Its zero value is locked.
type Vault struct {
	keysMu   sync.Mutex  // Guards key use, expiry and wiping.
	dbek     []byte      // Encrypts stored secrets and the CA private key.
	auditKey []byte      // Authenticates each audit entry and links it to the previous entry.
	ca       *crypto.CA  // Signs and caches host certificates for the proxy.
	deadline time.Time   // Wall time when the vault locks. Zero disables expiry.
	timer    *time.Timer // Locks the vault even without a request.
	notify   func()      // Reports an automatic lock.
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

// Unlocked reports whether the vault still has usable keys.
func (vault *Vault) Unlocked() bool {
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	return vault.unlocked()
}

// unlocked wipes overdue keys before use. The caller holds keysMu.
func (vault *Vault) unlocked() bool {
	if !vault.deadline.IsZero() && !time.Now().Before(vault.deadline) {
		vault.autoLock()
	}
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

// Lock wipes the DBEK and audit key and drops the CA.
func (vault *Vault) Lock() {
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	vault.replaceKeys(nil, nil, nil)
}

// LockAfter sets the deadline for key use and starts the timer that wipes idle keys.
func (vault *Vault) LockAfter(after time.Duration, notify func()) {
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	vault.stopTimer()
	if after <= 0 || vault.dbek == nil {
		return
	}
	vault.deadline = time.Now().Round(0).Add(after)
	vault.notify = notify
	var timer *time.Timer
	timer = time.AfterFunc(after, func() {
		vault.keysMu.Lock()
		defer vault.keysMu.Unlock()
		if vault.timer == timer {
			vault.autoLock()
		}
	})
	vault.timer = timer
}

// autoLock wipes the keys under keysMu. Notification delivery runs independently.
func (vault *Vault) autoLock() {
	notify := vault.notify
	vault.replaceKeys(nil, nil, nil)
	if notify != nil {
		go notify()
	}
}

func (vault *Vault) stopTimer() {
	if vault.timer != nil {
		vault.timer.Stop()
	}
	vault.timer = nil
	vault.deadline = time.Time{}
	vault.notify = nil
}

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
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	vault.replaceKeys(dbek, auditKey, ca)
	return nil
}

// replaceKeys wipes the previous buffers under the write lock.
func (vault *Vault) replaceKeys(dbek, auditKey []byte, ca *crypto.CA) {
	vault.stopTimer()
	clear(vault.dbek)
	clear(vault.auditKey)
	vault.dbek = dbek
	vault.auditKey = auditKey
	vault.ca = ca
}

// WrapDBEK encrypts the database key with the new slot's wrapping key.
func (vault *Vault) WrapDBEK(wrappingKey []byte) ([]byte, error) {
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	if !vault.unlocked() {
		return nil, ErrLocked
	}
	return crypto.Seal(wrappingKey, vault.dbek, []byte(crypto.DBEKAAD))
}

// EncryptSecret encrypts the value with the DBEK and binds it to the supplied associated data.
func (vault *Vault) EncryptSecret(value, aad []byte) ([]byte, error) {
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	if !vault.unlocked() {
		return nil, ErrLocked
	}
	return crypto.Seal(vault.dbek, value, aad)
}

// DecryptSecret opens a secret using the same associated data supplied at encryption.
func (vault *Vault) DecryptSecret(sealed, aad []byte) ([]byte, error) {
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	if !vault.unlocked() {
		return nil, ErrLocked
	}
	return crypto.Open(vault.dbek, sealed, aad)
}

// SignCertificate returns the host's cached TLS certificate or signs one with the Clavis CA.
func (vault *Vault) SignCertificate(host string) (*tls.Certificate, error) {
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	if !vault.unlocked() {
		return nil, ErrLocked
	}
	return crypto.IssueCertificate(vault.ca, host)
}

// SignAuditLog computes the MAC that links the entry to the previous audit record.
func (vault *Vault) SignAuditLog(previousMAC, entry []byte) ([]byte, error) {
	vault.keysMu.Lock()
	defer vault.keysMu.Unlock()
	if !vault.unlocked() {
		return nil, ErrLocked
	}
	return crypto.ChainMAC(vault.auditKey, previousMAC, entry), nil
}
