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
	if err != nil {
		t.Fatalf("seal failed: %v", err)
	}
	req := Request{
		Kind:       VaultKeystore,
		Ciphertext: ciphertext,
		IV:         nonce,
		Salt:       salt,
		Candidates: []string{"wrong-one", "correct-horse", "another-wrong"},
	}
	res, err := Extract(req, DefaultOptions())
	if err != nil {
		t.Fatalf("extract failed: %v", err)
	}
	if res.Candidate != "correct-horse" {
		t.Fatalf("unexpected candidate %q", res.Candidate)
	}
	if !bytes.Equal(res.Key, key) {
		t.Fatalf("recovered key mismatch")
	}
	if res.KeyHex != hex.EncodeToString(key) {
		t.Fatalf("key hex mismatch")
	}
	if res.Attempts != 2 {
		t.Fatalf("expected 2 attempts, got %d", res.Attempts)
	}
	if res.Checksum != KeyChecksum(key) {
		t.Fatalf("checksum mismatch")
	}
}

func TestExtractVaultNoMatch(t *testing.T) {
	key := sampleKey()
	salt := []byte("salt-vault")
	nonce := []byte("nonce-000002")
	ciphertext, err := Seal(VaultVault, "vault-passphrase", salt, nonce, key, 64)
	if err != nil {
		t.Fatalf("seal failed: %v", err)
	}
	req := Request{
		Kind:       VaultVault,
		Ciphertext: ciphertext,
		IV:         nonce,
		Salt:       salt,
		Iterations: 64,
		Candidates: []string{"nope", "still-nope"},
	}
	if _, err := Extract(req, DefaultOptions()); !errors.Is(err, ErrNoMatch) {
		t.Fatalf("expected ErrNoMatch, got %v", err)
	}
	req.Candidates = []string{"vault-passphrase"}
	res, err := Extract(req, DefaultOptions())
	if err != nil {
		t.Fatalf("extract failed: %v", err)
	}
	if !bytes.Equal(res.Key, key) {
		t.Fatalf("recovered vault key mismatch")
	}
	if res.Iterations != 64 {
		t.Fatalf("expected 64 iterations, got %d", res.Iterations)
	}
}
