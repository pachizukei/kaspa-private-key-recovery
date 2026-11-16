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
}

func main() {
	iterations := flag.Int("iterations", 4096, "vault iteration count")
	flag.Usage = usage
	flag.Parse()
	args := flag.Args()
	if len(args) < 5 {
		usage()
		os.Exit(2)
	}
	kind := kaspaprivate.VaultKind(args[0])
	if kind != kaspaprivate.VaultKeystore && kind != kaspaprivate.VaultVault {
		fmt.Fprintf(os.Stderr, "unknown vault kind %q\n", args[0])
		os.Exit(2)
	}
	ciphertext, err := hex.DecodeString(args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid ciphertext hex: %v\n", err)
		os.Exit(2)
	}
	iv, err := hex.DecodeString(args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid iv hex: %v\n", err)
		os.Exit(2)
	}
	salt, err := hex.DecodeString(args[3])
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid salt hex: %v\n", err)
		os.Exit(2)
	}
	req := kaspaprivate.Request{
		Kind:       kind,
		Ciphertext: ciphertext,
		IV:         iv,
		Salt:       salt,
		Iterations: *iterations,
		Candidates: args[4:],
	}
	res, err := kaspaprivate.Extract(req, kaspaprivate.DefaultOptions())
	if err != nil {
		fmt.Fprintf(os.Stderr, "extraction failed: %v\n", err)
		os.Exit(1)
	}
	out, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}
