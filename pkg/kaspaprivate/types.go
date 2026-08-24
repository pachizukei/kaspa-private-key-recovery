package kaspaprivate

import "errors"

// VaultKind identifies the offline container that holds the key material.
type VaultKind string

const (
	VaultKeystore VaultKind = "keystore"
	VaultVault    VaultKind = "vault"
)

// ErrUnsupportedVault is returned when a container kind cannot be parsed.
var ErrUnsupportedVault = errors.New("unsupported vault kind")

// ErrNoMatch is returned when the candidate list is exhausted without a hit.
var ErrNoMatch = errors.New("no candidate matched the container")

// Request describes one offline extraction run.
type Request struct {
	Kind       VaultKind
	KDF        string
	Ciphertext []byte
	Salt       []byte
	IV         []byte
	Iterations int
	Candidates []string
}

// Result carries the recovered key material and the metadata needed to audit it.
type Result struct {
	Kind       VaultKind
	Key        []byte
	KeyHex     string
	Candidate  string
	Attempts   int
	Iterations int
	Checksum   string
}

// Options tunes a single extraction run.
type Options struct {
	MaxIterations int
}

// DefaultOptions returns conservative offline limits.
func DefaultOptions() Options {
	return Options{MaxIterations: 2000000}
}
