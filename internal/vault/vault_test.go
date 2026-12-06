package vault

import (
	"bytes"
	"errors"
	"testing"

	"github.com/reznik99/clavisd/internal/crypto"
)

func TestWipeKeyOnError(t *testing.T) {
	dbek := bytes.Repeat([]byte{0xa5}, crypto.KeySize)
	original := bytes.Clone(dbek)
	var err error
	wipeKeyOnError(dbek, &err)
	if !bytes.Equal(dbek, original) {
		t.Fatal("wiped the live DBEK on success")
	}
	err = errors.New("invalid CA")
	wipeKeyOnError(dbek, &err)
	if !bytes.Equal(dbek, make([]byte, crypto.KeySize)) {
		t.Fatal("left the DBEK in its original buffer on error")
	}
}

func TestUnlockRejectsInvalidCA(t *testing.T) {
	var keyVault Vault
	caCert, sealedCAKey, err := keyVault.Create()
	if err != nil {
		t.Fatal(err)
	}
	wrappingKey := bytes.Repeat([]byte{0x42}, crypto.KeySize)
	wrappedDBEK, err := keyVault.WrapDBEK(wrappingKey)
	if err != nil {
		t.Fatal(err)
	}
	keyVault.Lock()
	if err := keyVault.Unlock(wrappingKey, wrappedDBEK, nil, sealedCAKey); err == nil || keyVault.Unlocked() {
		t.Fatal("accepted a missing CA certificate")
	}
	if err := keyVault.Unlock(wrappingKey, wrappedDBEK, caCert, sealedCAKey); err != nil {
		t.Fatalf("unlock with the original certificate: %v", err)
	}
}

func TestLockWipesDatabaseAndAuditKeys(t *testing.T) {
	var keyVault Vault
	if _, _, err := keyVault.Create(); err != nil {
		t.Fatal(err)
	}
	dbek, auditKey := keyVault.dbek, keyVault.auditKey
	zeros := make([]byte, crypto.KeySize)
	if len(dbek) != len(zeros) || len(auditKey) != len(zeros) || bytes.Equal(dbek, zeros) || bytes.Equal(auditKey, zeros) {
		t.Fatal("expected two nonzero keys before lock")
	}

	keyVault.Lock()
	if !bytes.Equal(dbek, zeros) || !bytes.Equal(auditKey, zeros) {
		t.Fatal("lock did not zero both original key buffers")
	}
	if _, err := keyVault.EncryptSecret([]byte("test"), nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("encrypt after lock: got %v, want ErrLocked", err)
	}
}
