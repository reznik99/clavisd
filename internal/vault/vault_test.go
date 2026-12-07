package vault

import (
	"bytes"
	"errors"
	"testing"
	"testing/synctest"
	"time"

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

func TestOverdueKeyUseWipesBeforeTimerFires(t *testing.T) {
	var keyVault Vault
	if _, _, err := keyVault.Create(); err != nil {
		t.Fatal(err)
	}
	locked := make(chan struct{})
	keyVault.LockAfter(time.Hour, func() { close(locked) })
	dbek, auditKey := keyVault.dbek, keyVault.auditKey
	// Model a machine waking after expiry while the original timer still has an hour left.
	keyVault.deadline = time.Now().Round(0).Add(-time.Hour)
	if _, err := keyVault.EncryptSecret([]byte("first request after wake"), nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("got %v, want ErrLocked", err)
	}
	select {
	case <-locked:
	case <-time.After(5 * time.Second):
		t.Fatal("overdue key use did not trigger the wipe")
	}
	zeros := make([]byte, crypto.KeySize)
	if keyVault.Unlocked() || !bytes.Equal(dbek, zeros) || !bytes.Equal(auditKey, zeros) {
		t.Fatal("expired vault retained its keys")
	}
}

func TestLockAfterCanBeReplacedOrDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var keyVault Vault
		if _, _, err := keyVault.Create(); err != nil {
			t.Fatal(err)
		}
		defer keyVault.Lock()
		keyVault.LockAfter(time.Second, func() { t.Error("old timer fired") })
		keyVault.LockAfter(time.Hour, func() { t.Error("disabled timer fired") })
		time.Sleep(2 * time.Second)
		if !keyVault.Unlocked() {
			t.Fatal("old timer locked the vault")
		}
		keyVault.LockAfter(0, nil)
		time.Sleep(2 * time.Hour)
		if !keyVault.Unlocked() {
			t.Fatal("zero duration enabled auto-lock")
		}
	})
}
