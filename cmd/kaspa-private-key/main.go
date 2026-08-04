package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/pachizukei/kaspa-private-key-recovery/pkg/kaspaprivate"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: kaspa-private-key <keystore|vault> <ciphertext-hex> <iv-hex> <salt-hex> <candidate> [candidate ...]")
	fmt.Fprintln(os.Stderr, "flags: -iterations N (vault only, default 4096)")
