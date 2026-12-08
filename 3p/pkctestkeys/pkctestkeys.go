// Package pkctestkeys embeds the RFC 9500 test keys so tests never generate a
// key: https://www.rfc-editor.org/rfc/rfc9500.html. The Ed25519 key is the
// RFC 9421 example seed. The key files carry the Revised BSD (3-clause)
// licence - see LICENSE here. These vectors are public by design; never use
// them for anything real.
//
// One encoding per key: PEM (PKCS#1 for RSA, SEC1 for EC) and raw hex for
// Ed25519.
package pkctestkeys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
)

var (
	//go:embed keys/rsa1024.pem
	rsa1024PEM []byte
	//go:embed keys/rsa2048.pem
	rsa2048PEM []byte
	//go:embed keys/rsa4096.pem
	rsa4096PEM []byte
	//go:embed keys/ec256.pem
	ec256PEM []byte
	//go:embed keys/ec384.pem
	ec384PEM []byte
	//go:embed keys/ec521.pem
	ec521PEM []byte
	//go:embed keys/ed25519.seed.hex
	ed25519SeedHex string
)

// PEM bodies for tests that exercise the file and PEM parsers.
func RSA1024PEM() []byte { return rsa1024PEM }
func RSA2048PEM() []byte { return rsa2048PEM }
func RSA4096PEM() []byte { return rsa4096PEM }
func EC256PEM() []byte   { return ec256PEM }
func EC384PEM() []byte   { return ec384PEM }
func EC521PEM() []byte   { return ec521PEM }

// Ed25519Seed returns the RFC 9421 seed bytes.
func Ed25519Seed() []byte {
	seed, err := hex.DecodeString(strings.TrimSpace(ed25519SeedHex))
	if err != nil {
		panic(fmt.Sprintf("pkctestkeys: Ed25519 seed: %v", err))
	}
	return seed
}

// Ed25519 is the RFC 9421 example key.
func Ed25519() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(Ed25519Seed()) }

// Parsed keys. Each call reparses, so callers that mangle a key get their
// own copy.
func RSA1024() *rsa.PrivateKey { return parsePKCS1(rsa1024PEM) }
func RSA2048() *rsa.PrivateKey { return parsePKCS1(rsa2048PEM) }
func RSA4096() *rsa.PrivateKey { return parsePKCS1(rsa4096PEM) }

func EC256() *ecdsa.PrivateKey { return parseSEC1(ec256PEM) }
func EC384() *ecdsa.PrivateKey { return parseSEC1(ec384PEM) }
func EC521() *ecdsa.PrivateKey { return parseSEC1(ec521PEM) }

func parsePKCS1(pemBytes []byte) *rsa.PrivateKey {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		panic("pkctestkeys: no PEM block")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		panic(fmt.Sprintf("pkctestkeys: RSA: %v", err))
	}
	return key
}

func parseSEC1(pemBytes []byte) *ecdsa.PrivateKey {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		panic("pkctestkeys: no PEM block")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		panic(fmt.Sprintf("pkctestkeys: EC: %v", err))
	}
	return key
}
