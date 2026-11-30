package api_test

import "crypto/ed25519"

// newEd25519 derives a private key from a 32-byte seed.
func newEd25519(seed []byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed) }
