package kaspaprivate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	keySize   = 32
	nonceSize = 12
)

// DeriveKey stretches a candidate passphrase into a 32 byte key.
// The keystore profile uses single round SHA-256; the vault profile uses
// iterated HMAC-SHA-256 so that both container families stay deterministic.
func DeriveKey(kind VaultKind, candidate string, salt []byte, iterations int) ([]byte, error) {
