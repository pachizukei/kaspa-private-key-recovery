package kaspaprivate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func sampleKey() []byte {
	sum := sha256.Sum256([]byte("kaspa-recovery-fixture"))
	return sum[:]
}

func TestExtractKeystore(t *testing.T) {
	key := sampleKey()
	salt := []byte("salt-keystore")
	nonce := []byte("nonce-000001")
	ciphertext, err := Seal(VaultKeystore, "correct-horse", salt, nonce, key, 0)
