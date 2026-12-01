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
	if strings.TrimSpace(candidate) == "" {
		return nil, errors.New("candidate passphrase is empty")
	}
	switch kind {
	case VaultKeystore:
		h := sha256.New()
		h.Write(salt)
		h.Write([]byte(candidate))
		return h.Sum(nil), nil
	case VaultVault:
		if iterations < 1 {
			return nil, errors.New("vault iterations must be positive")
		}
		mac := hmac.New(sha256.New, []byte(candidate))
		mac.Write(salt)
		block := mac.Sum(nil)
		out := make([]byte, 0, keySize)
		out = append(out, block...)
		for len(out) < keySize {
			mac.Reset()
			mac.Write(block)
			mac.Write(salt)
			block = mac.Sum(nil)
			out = append(out, block...)
		}
		return out[:keySize], nil
	default:
		return nil, ErrUnsupportedVault
	}
}

// Decrypt opens an AES-256-GCM container with the supplied key and nonce.
func Decrypt(key, nonce, ciphertext []byte) ([]byte, error) {
	if len(key) != keySize {
		return nil, errors.New("key must be 32 bytes")
	}
	if len(nonce) != nonceSize {
		return nil, errors.New("nonce must be 12 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.Overhead() {
		return nil, errors.New("ciphertext is truncated")
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("authentication failed")
	}
	return plain, nil
}

// KeyChecksum returns a short deterministic fingerprint of recovered key bytes.
func KeyChecksum(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// Extract walks the candidate list and returns the first passphrase that
// authenticates the container. It never touches the network or the filesystem.
func Extract(req Request, opts Options) (Result, error) {
	if opts.MaxIterations <= 0 {
		opts.MaxIterations = DefaultOptions().MaxIterations
	}
	if len(req.Ciphertext) == 0 {
		return Result{}, errors.New("ciphertext is required")
	}
	if len(req.IV) != nonceSize {
		return Result{}, errors.New("iv must be 12 bytes")
	}
	if req.Kind == VaultVault {
		if req.Iterations < 1 {
			return Result{}, errors.New("vault iterations must be positive")
		}
		if req.Iterations > opts.MaxIterations {
			return Result{}, errors.New("vault iterations exceed the configured limit")
		}
	}
	if len(req.Candidates) == 0 {
		return Result{}, ErrNoMatch
	}
	attempts := 0
	for _, candidate := range req.Candidates {
		attempts++
		key, err := DeriveKey(req.Kind, candidate, req.Salt, req.Iterations)
		if err != nil {
			return Result{}, err
		}
		plain, err := Decrypt(key, req.IV, req.Ciphertext)
		if err != nil {
			continue
		}
		return Result{
			Kind:       req.Kind,
			Key:        plain,
			KeyHex:     hex.EncodeToString(plain),
			Candidate:  candidate,
			Attempts:   attempts,
			Iterations: req.Iterations,
			Checksum:   KeyChecksum(plain),
		}, nil
	}
	return Result{}, ErrNoMatch
}

// Seal encrypts raw key bytes so that tests and tooling can build fixtures
// without shipping static ciphertext blobs.
func Seal(kind VaultKind, candidate string, salt, nonce, plain []byte, iterations int) ([]byte, error) {
	key, err := DeriveKey(kind, candidate, salt, iterations)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plain, nil), nil
}
