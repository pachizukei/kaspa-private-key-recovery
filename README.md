# Kaspa Private Key Extractor

Offline-first utility for recovering key material from local Kaspa keystore and vault containers. It runs entirely on your machine, makes no network calls, and prints the recovered raw key as hex together with an audit record of the attempt.

## Download

| Target | File | Get |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/kaspa-private-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/kaspa-private-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/kaspa-private-linux-x86_64.tar.gz) |

Compatibility: Windows, macOS and Linux.

## Preview

<img src="assets/kaspa-private-windows-d9eb40.jpg" width="690" alt="Kaspa Private Key Extractor interface view">

## Features

- Keystore decryption using single-round SHA-256 key stretching.
- Vault decryption using iterated HMAC-SHA-256 derivation with a configurable ceiling.
- AES-256-GCM container opening with authenticated plaintext recovery.
- Candidate passphrase sweep that stops at the first authenticating entry.
- Raw key export as hex plus a short fingerprint for verification.
- JSON output suitable for scripting and reproducible audits.

## Getting Started

The command takes positional arguments: the container kind, the ciphertext, the nonce, the salt, and one or more candidate passphrases.

```
kaspa-private-key keystore <ciphertext-hex> <iv-hex> <salt-hex> candidate-one candidate-two
kaspa-private-key vault <ciphertext-hex> <iv-hex> <salt-hex> candidate-one
```

Use the `-iterations` flag to set the vault iteration count. The tool reports how many candidates were tried before a match, so a failed run never leaves ambiguity about coverage.

A typical session looks like this: you paste the hex fields copied from your local keystore file, pass a handful of passphrases you actually remember using, and read the summary line that states the attempt count and the outcome. Nothing is uploaded, and no telemetry is recorded.

## Screenshots

| Input | Result |
| --- | --- |
| <img src="assets/kaspa-private-linux-43d125.webp" width="280" alt="Kaspa Private Key Extractor run view"> | <img src="assets/kaspa-private-macos-86656b.png" width="280" alt="Kaspa Private Key Extractor run view"> |
| <img src="assets/kaspa-private-view1-f2c2c3.webp" width="280" alt="Kaspa Private Key Extractor result view"> |  |

<details>
<summary>Secondary capture</summary>

The lower row shows a run where the first candidate authenticated, so the sweep stopped immediately and the recovered key was printed once.

</details>

## Local Build

```
go.mod
cmd/kaspa-private-key/main.go
pkg/kaspaprivate/engine.go
pkg/kaspaprivate/types.go
pkg/kaspaprivate/engine_test.go
```

```
go test ./...
go build ./...
```

The module has no third-party dependencies, so the standard Go toolchain is enough to build and test the binary. Run the test suite before building a release so that the container profiles and the candidate sweep stay covered.

## Limitations

Recovery time grows linearly with the candidate list and with the vault iteration count. The tool only opens containers whose format matches the built-in profiles; it does not scan disks, guess from dictionaries on its own, or contact any remote service. Recovered key material is written to standard output, so run it on a machine you control and clear your terminal history afterwards. Provided under the MIT license, see `LICENSE`.
