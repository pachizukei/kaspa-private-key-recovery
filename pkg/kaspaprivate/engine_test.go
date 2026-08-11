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
