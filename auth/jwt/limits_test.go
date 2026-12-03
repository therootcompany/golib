// Copyright 2026 AJ ONeal <aj@therootcompany.com> (https://therootcompany.com)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0

package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// oddOfBits returns an odd integer with exactly bits bits, i.e. a modulus
// shape that is neither too small nor a product of two primes.
func oddOfBits(bits int) *big.Int {
	n := big.NewInt(1).Lsh(big.NewInt(1), uint(bits-1))
	return n.SetBit(n, 0, 1)
}

// b64url encodes a JWS segment so the tests spell out the JSON instead of
// pasting an opaque base64 blob.
func b64url(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func rsaJWK(n *big.Int, kid string) []byte {
	return []byte(fmt.Sprintf(`{"kty":"RSA","kid":%q,"e":"AQAB","n":%q}`,
		kid, base64.RawURLEncoding.EncodeToString(n.Bytes())))
}

func TestParsePublicJWK_RSAModulusAtLimit(t *testing.T) {
	start := time.Now()
	pub, err := ParsePublicJWK(rsaJWK(oddOfBits(MaxRSAModulusBytes*8), "at-limit"))
	if err != nil {
		t.Fatalf("ParsePublicJWK(4096-bit modulus): %v", err)
	}
	modulus, ok := pub.Key.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("key type = %T, want *rsa.PublicKey", pub.Key)
	}
	if modulus.Size() != MaxRSAModulusBytes {
		t.Errorf("modulus size = %d bytes, want %d", modulus.Size(), MaxRSAModulusBytes)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Errorf("parsing a key at the limit took %s", time.Since(start))
	}
}

func TestParsePublicJWK_RSAModulusTooLarge(t *testing.T) {
	start := time.Now()
	_, err := ParsePublicJWK(rsaJWK(oddOfBits(MaxRSAModulusBytes*8+1), "over-limit"))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("oversized modulus rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestParsePublicJWK_RSAModulusEnormous(t *testing.T) {
	// 1 Mbit modulus: the go-jose CVE-2026-116587 shape. It must be rejected
	// before any modular arithmetic happens.
	start := time.Now()
	_, err := ParsePublicJWK(rsaJWK(oddOfBits(1_000_000), "dos-key"))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("1 Mbit modulus rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestParsePrivateJWK_RSAPrimeTooLarge(t *testing.T) {
	n := oddOfBits(MaxRSAModulusBytes * 8)
	p := oddOfBits(1_000_000)
	q := oddOfBits(1_000_000)
	jwk := fmt.Sprintf(`{"kty":"RSA","kid":"dos-priv","e":"AQAB","n":%q,"d":%q,"p":%q,"q":%q}`,
		base64.RawURLEncoding.EncodeToString(n.Bytes()),
		base64.RawURLEncoding.EncodeToString(oddOfBits(2048).Bytes()),
		base64.RawURLEncoding.EncodeToString(p.Bytes()),
		base64.RawURLEncoding.EncodeToString(q.Bytes()))

	start := time.Now()
	_, err := ParsePrivateJWK([]byte(jwk))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("oversized primes rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestParsePrivateJWK_RSAWrongPrimes(t *testing.T) {
	n := oddOfBits(2048)
	p := oddOfBits(1024)
	q := oddOfBits(1024)
	jwk := fmt.Sprintf(`{"kty":"RSA","kid":"bad-primes","e":"AQAB","n":%q,"d":%q,"p":%q,"q":%q}`,
		base64.RawURLEncoding.EncodeToString(n.Bytes()),
		base64.RawURLEncoding.EncodeToString(oddOfBits(2047).Bytes()),
		base64.RawURLEncoding.EncodeToString(p.Bytes()),
		base64.RawURLEncoding.EncodeToString(q.Bytes()))

	start := time.Now()
	_, err := ParsePrivateJWK([]byte(jwk))
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("error = %v, want ErrInvalidKey", err)
	}
	if !strings.Contains(err.Error(), "p * q != n") {
		t.Errorf("error = %v, want it to mention p * q != n", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("mismatched primes rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestParsePrivateJWK_RSAExponentNotLessThanModulus(t *testing.T) {
	n := oddOfBits(2048)
	jwk := fmt.Sprintf(`{"kty":"RSA","kid":"d-too-big","e":"AQAB","n":%q,"d":%q}`,
		base64.RawURLEncoding.EncodeToString(n.Bytes()),
		base64.RawURLEncoding.EncodeToString(oddOfBits(3000).Bytes()))

	_, err := ParsePrivateJWK([]byte(jwk))
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("error = %v, want ErrInvalidKey", err)
	}
}

func TestParsePrivateJWK_RSAExponentTooLarge(t *testing.T) {
	n := oddOfBits(2048)
	jwk := fmt.Sprintf(`{"kty":"RSA","kid":"d-enormous","e":"AQAB","n":%q,"d":%q}`,
		base64.RawURLEncoding.EncodeToString(n.Bytes()),
		base64.RawURLEncoding.EncodeToString(oddOfBits(1_000_000).Bytes()))

	start := time.Now()
	_, err := ParsePrivateJWK([]byte(jwk))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("oversized exponent rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestNewSharedSecret_OctetKeyTooLarge(t *testing.T) {
	_, err := NewSharedSecret(make([]byte, MaxOctetKeyBytes+1), "")
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if _, err := NewSharedSecret(make([]byte, MaxOctetKeyBytes), ""); err != nil {
		t.Errorf("NewSharedSecret(4096 bytes): %v", err)
	}
}

func TestParseSharedSecretJWK_OctetKeyBounds(t *testing.T) {
	big := base64.RawURLEncoding.EncodeToString(make([]byte, MaxOctetKeyBytes+1))
	_, err := ParseSharedSecretJWK([]byte(`{"kty":"oct","k":"` + big + `"}`))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}

	small := base64.RawURLEncoding.EncodeToString([]byte("short"))
	_, err = ParseSharedSecretJWK([]byte(`{"kty":"oct","k":"` + small + `"}`))
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("error = %v, want ErrInvalidKey", err)
	}
}

func TestDecodeRaw_TokenTooLarge(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString(make([]byte, MaxTokenBytes))
	token := b64url(`{"alg":"none"}`) + "." + payload + ".AAAAAAAA"

	start := time.Now()
	_, err := DecodeRaw(token)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("oversized token rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestRawJWT_UnmarshalJSON_TooLarge(t *testing.T) {
	data := []byte(fmt.Sprintf(`{"protected":"%s","payload":"","signature":""}`,
		strings.Repeat("A", MaxTokenBytes+1)))
	var raw RawJWT
	if err := json.Unmarshal(data, &raw); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
}

func TestDecodeRaw_SignatureTooLarge(t *testing.T) {
	sig := base64.RawURLEncoding.EncodeToString(make([]byte, MaxSignatureBytes+1))
	token := b64url(`{"alg":"none"}`) + "." + b64url(`{}`) + "." + sig
	_, err := DecodeRaw(token)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
}

func TestParseWellKnownJWKs_TooManyKeys(t *testing.T) {
	keys := make([]string, 0, MaxJWKSetKeys+1)
	for i := range MaxJWKSetKeys + 1 {
		keys = append(keys, string(rsaJWK(oddOfBits(1024), fmt.Sprintf("key-%d", i))))
	}
	doc := `{"keys":[` + strings.Join(keys, ",") + `]}`

	_, err := ParseWellKnownJWKs([]byte(doc))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
}

func TestParseWellKnownJWKs_KeyLimitOK(t *testing.T) {
	keys := make([]string, 0, MaxJWKSetKeys)
	for i := range MaxJWKSetKeys {
		keys = append(keys, string(rsaJWK(oddOfBits(1024), fmt.Sprintf("key-%d", i))))
	}
	doc := `{"keys":[` + strings.Join(keys, ",") + `]}`

	jwks, err := ParseWellKnownJWKs([]byte(doc))
	if err != nil {
		t.Fatalf("ParseWellKnownJWKs: %v", err)
	}
	if len(jwks.Keys) != MaxJWKSetKeys {
		t.Errorf("key count = %d, want %d", len(jwks.Keys), MaxJWKSetKeys)
	}
}

func TestVerifyOneKey_RSARejectsOversizedSignature(t *testing.T) {
	pub, err := ParsePublicJWK(rsaJWK(oddOfBits(2048), "verify-test"))
	if err != nil {
		t.Fatalf("ParsePublicJWK: %v", err)
	}

	jws, err := Decode(b64url(`{"alg":"RS256","kid":"verify-test"}`) +
		"." + b64url(`{}`) + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 600)))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	v, err := NewVerifier([]PublicKey{*pub})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	err = v.Verify(jws)
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("error = %v, want ErrSignatureInvalid", err)
	}
}

func TestFromPublicKey_RSAModulusTooLarge(t *testing.T) {
	start := time.Now()
	_, err := FromPublicKey(&rsa.PublicKey{N: oddOfBits(MaxRSAModulusBytes*8 + 1), E: 65537})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestFromPublicKey_RSAModulusTooSmall(t *testing.T) {
	_, err := FromPublicKey(&rsa.PublicKey{N: oddOfBits(512), E: 65537})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("error = %v, want ErrInvalidKey", err)
	}
}

func TestFromPublicKey_AtLimit(t *testing.T) {
	pub, err := FromPublicKey(&rsa.PublicKey{N: oddOfBits(MaxRSAModulusBytes * 8), E: 65537})
	if err != nil {
		t.Fatalf("FromPublicKey(4096-bit modulus): %v", err)
	}
	if pub.KeyType() != "RSA" {
		t.Errorf("key type = %q, want RSA", pub.KeyType())
	}
}

func TestFromPrivateKey_RSAModulusTooLarge(t *testing.T) {
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: oddOfBits(8192), E: 65537},
		D:         oddOfBits(8191),
		Primes:    []*big.Int{oddOfBits(4096), oddOfBits(4096)},
	}
	start := time.Now()
	_, err := FromPrivateKey(priv, "oversized")
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestFromPrivateKey_RSAExponentTooLarge(t *testing.T) {
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: oddOfBits(2048), E: 65537},
		D:         oddOfBits(1_000_000),
		Primes:    []*big.Int{oddOfBits(1024), oddOfBits(1024)},
	}
	start := time.Now()
	_, err := FromPrivateKey(priv, "oversized-exponent")
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestNewVerifier_RejectsOversizedKey(t *testing.T) {
	start := time.Now()
	_, err := NewVerifier([]PublicKey{{
		Key: &rsa.PublicKey{N: oddOfBits(8192), E: 65537},
		KID: "oversized",
	}})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Errorf("rejected after %s, want a fast rejection", time.Since(start))
	}
}

func TestNewSigner_RejectsOversizedKey(t *testing.T) {
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: oddOfBits(8192), E: 65537},
		D:         oddOfBits(8191),
		Primes:    []*big.Int{oddOfBits(4096), oddOfBits(4096)},
	}
	_, err := NewSigner([]*PrivateKey{{privKey: priv, KID: "oversized"}})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
}

func TestNewSigner_RejectsOversizedRetiredKey(t *testing.T) {
	signer, err := NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	retired := PublicKey{Key: &rsa.PublicKey{N: oddOfBits(8192), E: 65537}, KID: "retired-big"}
	_, err = NewSigner([]*PrivateKey{signer}, retired)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
}

func TestNewHMACSigner_RejectsOversizedSecret(t *testing.T) {
	// The secret is built by hand here; NewSharedSecret would never allow it.
	secret := &SharedSecret{secret: make([]byte, MaxOctetKeyBytes+1), KID: "huge"}
	_, err := NewHMACSigner(crypto.SHA256, secret)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
}

func TestNewHMACVerifier_RejectsShortSecret(t *testing.T) {
	secret := &SharedSecret{secret: []byte("short"), KID: "tiny"}
	_, err := NewHMACVerifier(crypto.SHA256, secret)
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("error = %v, want ErrInvalidKey", err)
	}
}

// jwkSetOfKeys builds a JWK Set document with n keys whose moduli are exactly
// 1024 bits - the smallest allowed key, so n keys is the largest document the
// key-count bound can produce.
func jwkSetOfKeys(n int) []byte {
	keys := make([]string, 0, n)
	for range n {
		keys = append(keys, string(rsaJWK(oddOfBits(MinRSAModulusBytes*8), "key")))
	}
	return []byte(`{"keys":[` + strings.Join(keys, ",") + `]}`)
}

func TestParseWellKnownJWKs_KeyCeilingDocument(t *testing.T) {
	doc := jwkSetOfKeys(MaxJWKSetKeys)
	if len(doc) > MaxJWKSetBytes {
		t.Fatalf("a set at the key ceiling is %d bytes, over MaxJWKSetBytes = %d", len(doc), MaxJWKSetBytes)
	}
	start := time.Now()
	jwks, err := ParseWellKnownJWKs(doc)
	if err != nil {
		t.Fatalf("ParseWellKnownJWKs(%d keys): %v", MaxJWKSetKeys, err)
	}
	if len(jwks.Keys) != MaxJWKSetKeys {
		t.Errorf("key count = %d, want %d", len(jwks.Keys), MaxJWKSetKeys)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Errorf("parsing a document at the ceiling took %s", time.Since(start))
	}
}

func TestCheckPublicKeySize_Ed25519WrongLength(t *testing.T) {
	// ed25519.Verify panics on a key of the wrong length, so this check is
	// load-bearing: it has to reject before any crypto runs.
	for _, size := range []int{31, 33, 0, 64} {
		_, err := NewVerifier([]PublicKey{{Key: ed25519.PublicKey(make([]byte, size)), KID: "bad"}})
		if !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("Ed25519 key of %d bytes: error = %v, want ErrInvalidKey", size, err)
		}
	}
}

func TestCheckPublicKeySize_NilCurve(t *testing.T) {
	// A zero-value *ecdsa.PublicKey has a nil Curve. ecInfo used to dereference
	// it in the error path, which is a crash in our code, not the stdlib. Every
	// entry point that takes a public key must refuse it instead.
	keys := []CryptoPublicKey{
		&ecdsa.PublicKey{},
		&ecdsa.PublicKey{X: big.NewInt(1), Y: big.NewInt(2)},
	}
	for _, key := range keys {
		if _, err := FromPublicKey(key); !errors.Is(err, ErrUnsupportedCurve) {
			t.Fatalf("FromPublicKey(nil curve): error = %v, want ErrUnsupportedCurve", err)
		}
		if _, err := NewVerifier([]PublicKey{{Key: key, KID: "nil-curve"}}); !errors.Is(err, ErrUnsupportedCurve) {
			t.Fatalf("NewVerifier(nil curve): error = %v, want ErrUnsupportedCurve", err)
		}
	}
	// A nil Curve reaches the same guard through the private-key path.
	if _, err := FromPrivateKey(&ecdsa.PrivateKey{}, "nil-curve"); !errors.Is(err, ErrUnsupportedCurve) {
		t.Fatalf("FromPrivateKey(nil curve): error = %v, want ErrUnsupportedCurve", err)
	}
}

func TestCheckPublicKeySize_ECKeyWithoutPoint(t *testing.T) {
	// crypto/ecdsa panics on nil coordinates, so a key with no point has to be
	// refused before encode or Bytes() ever runs.
	for _, key := range []CryptoPublicKey{
		&ecdsa.PublicKey{Curve: elliptic.P256()},
		&ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1)},
		&ecdsa.PublicKey{Curve: elliptic.P384(), Y: big.NewInt(1)},
	} {
		if _, err := FromPublicKey(key); !errors.Is(err, ErrMissingKeyData) {
			t.Fatalf("FromPublicKey(EC key without a point): error = %v, want ErrMissingKeyData", err)
		}
		if _, err := NewVerifier([]PublicKey{{Key: key, KID: "no-point"}}); !errors.Is(err, ErrMissingKeyData) {
			t.Fatalf("NewVerifier(EC key without a point): error = %v, want ErrMissingKeyData", err)
		}
	}
	// A coordinate wider than the curve is neither a crash nor a cost - Go
	// refuses it itself ("overflowing coordinate") in microseconds. Assert it is
	// refused; the sentinel is the stdlib's, not ours.
	wide := &ecdsa.PublicKey{Curve: elliptic.P256(), X: oddOfBits(2048), Y: oddOfBits(2048)}
	if _, err := FromPublicKey(wide); err == nil {
		t.Fatal("FromPublicKey accepted an EC key with a 2048-bit coordinate")
	}
}

func TestFromPrivateKey_NoSigner(t *testing.T) {
	if _, err := FromPrivateKey(nil, "no-key"); !errors.Is(err, ErrNoSigningKey) {
		t.Fatalf("error = %v, want ErrNoSigningKey", err)
	}
}

func TestFromPrivateKey_ECPrivateWithoutD(t *testing.T) {
	priv := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}
	if _, err := FromPrivateKey(priv, "no-d"); !errors.Is(err, ErrMissingKeyData) {
		t.Fatalf("error = %v, want ErrMissingKeyData", err)
	}
}

func TestFromPrivateKey_RSAMissingPrime(t *testing.T) {
	// Precompute() dereferences every prime factor; a nil factor is a crash.
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: oddOfBits(2048), E: 65537},
		D:         oddOfBits(2047),
		Primes:    []*big.Int{nil, nil},
	}
	if _, err := FromPrivateKey(priv, "nil-primes"); !errors.Is(err, ErrMissingKeyData) {
		t.Fatalf("error = %v, want ErrMissingKeyData", err)
	}
}

func TestFromPrivateKey_Ed25519WrongLength(t *testing.T) {
	// ed25519.PrivateKey.Public() copies priv[32:], so a short private key yields
	// a zero-filled 32-byte public key that passes the public-side check. The
	// private length is bounded at entry, not left to NewSigner's test
	// round-trip to discover.
	for _, size := range []int{0, 32, 63, 65, 128} {
		priv := ed25519.PrivateKey(make([]byte, size))
		if _, err := FromPrivateKey(priv, "bad-ed"); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("Ed25519 private key of %d bytes: error = %v, want ErrInvalidKey", size, err)
		}
		if _, err := NewSigner([]*PrivateKey{{privKey: priv, KID: "bad-ed"}}); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("NewSigner with a %d-byte Ed25519 key: error = %v, want ErrInvalidKey", size, err)
		}
		start := time.Now()
		if err := checkPrivateKeySize(priv); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("checkPrivateKeySize of %d bytes: error = %v, want ErrInvalidKey", size, err)
		}
		if time.Since(start) > 50*time.Millisecond {
			t.Errorf("rejected after %s, want a fast rejection", time.Since(start))
		}
	}
}

func TestCheckPublicKeySize_RSAExponent(t *testing.T) {
	// decodeRSA bounds "e"; a hand-built rsa.PublicKey now hits the same bound.
	for _, e := range []int{0, 1, 2, 4, -65537, 1 << 31} {
		_, err := FromPublicKey(&rsa.PublicKey{N: oddOfBits(2048), E: e})
		if !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("RSA exponent %d: error = %v, want ErrInvalidKey", e, err)
		}
	}
	if _, err := FromPublicKey(&rsa.PublicKey{N: oddOfBits(2048), E: 65537}); err != nil {
		t.Fatalf("RSA exponent 65537 should be accepted: %v", err)
	}
}

func TestFromPublicKey_UnsupportedCurve(t *testing.T) {
	// A hand-built curve is refused before any curve arithmetic, which is what
	// keeps crypto/elliptic from panicking on an invalid point.
	foreign := &elliptic.CurveParams{P: big.NewInt(23), N: big.NewInt(23), B: big.NewInt(5), Gx: big.NewInt(1), Gy: big.NewInt(2)}
	pub, err := FromPublicKey(&ecdsa.PublicKey{Curve: foreign, X: big.NewInt(1), Y: big.NewInt(2)})
	if pub != nil {
		t.Error("FromPublicKey returned a key for an unsupported curve")
	}
	if !errors.Is(err, ErrUnsupportedCurve) {
		t.Fatalf("error = %v, want ErrUnsupportedCurve", err)
	}
}

// TestStdlibGuarantees asserts the behaviours the standard library already
// enforces. These exist so a future Go change that weakens them fails here
// rather than quietly narrowing our bounds. See the comment in limits.go.
func TestStdlibGuarantees(t *testing.T) {
	digest := []byte("signing-input")

	// Go rejects RSA moduli under 1024 bits on every Sign/Verify/Encrypt.
	small := &rsa.PublicKey{N: oddOfBits(512), E: 65537}
	if err := rsa.VerifyPKCS1v15(small, crypto.SHA256, digest, make([]byte, small.Size())); err == nil {
		t.Error("stdlib accepted a 512-bit RSA modulus")
	}

	// Go rejects a signature whose width differs from the modulus.
	key := &rsa.PublicKey{N: oddOfBits(2048), E: 65537}
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, make([]byte, 4096)); err == nil {
		t.Error("stdlib accepted a signature wider than the modulus")
	}

	// ecdsa.Verify rejects r and s outside the curve order before any curve math.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub, err := FromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("FromPublicKey: %v", err)
	}
	hugeR := big.NewInt(1).Lsh(big.NewInt(1), 2048)
	if ecdsa.Verify(pub.Key.(*ecdsa.PublicKey), digest, hugeR, hugeR) {
		t.Error("stdlib accepted an ECDSA signature with r, s above the curve order")
	}
}

func TestVerifyOneKey_ECDSARejectsOutOfRangeRS(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub, err := FromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("FromPublicKey: %v", err)
	}
	jws, err := Decode(b64url(`{"alg":"ES256"}`) +
		"." + b64url(`{}`) + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64)))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	v, err := NewVerifier([]PublicKey{*pub})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if err := v.Verify(jws); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("error = %v, want ErrSignatureInvalid", err)
	}
}

func TestEncode_DegenerateKeys(t *testing.T) {
	// Thumbprint and MarshalJSON are exported, and PublicKey.Key is exported, so
	// a key assembled in code never passed through the entry checks. encode has
	// to refuse the missing pieces instead of dereferencing them.
	for _, key := range []CryptoPublicKey{
		&rsa.PublicKey{},
		&ecdsa.PublicKey{},
		&ecdsa.PublicKey{Curve: elliptic.P256()},
	} {
		k := PublicKey{Key: key, KID: "degenerate"}
		if _, err := k.Thumbprint(); err == nil {
			t.Errorf("Thumbprint(%T): no error, want ErrMissingKeyData", key)
		}
		if _, err := json.Marshal(k); err == nil {
			t.Errorf("MarshalJSON(%T): no error, want ErrMissingKeyData", key)
		}
	}
}

// A ceiling violation satisfies the domain sentinel and ErrTooLarge; a floor
// violation satisfies the domain sentinel only. The axes stay separate: ErrTooLarge
// means "refused because it is big", not "outside the accepted range".
func TestSentinelChain(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want []error
	}{
		{"RSA modulus over the ceiling",
			firstErr(FromPublicKey(&rsa.PublicKey{N: oddOfBits(8192), E: 65537})),
			[]error{ErrInvalidKey, ErrTooLarge}},
		{"token over the ceiling",
			firstErr(Decode(strings.Repeat("a", MaxTokenBytes+1))),
			[]error{ErrMalformedToken, ErrTooLarge}},
		{"JWK Set over the ceiling",
			firstErr(ParseWellKnownJWKs(jwkSetOfKeys(MaxJWKSetKeys + 1))),
			[]error{ErrInvalidKey, ErrTooLarge}},
		// Floors wrap ErrKeyTooSmall, the sentinel that predates this taxonomy.
		{"RSA modulus under the floor",
			firstErr(FromPublicKey(&rsa.PublicKey{N: oddOfBits(512), E: 65537})),
			[]error{ErrInvalidKey, ErrKeyTooSmall}},
		{"HMAC secret under the floor",
			firstErr(NewHMACVerifier(crypto.SHA256, &SharedSecret{secret: []byte("short"), KID: "tiny"})),
			[]error{ErrInvalidKey, ErrKeyTooSmall}},
		{"nil curve",
			firstErr(FromPublicKey(&ecdsa.PublicKey{})),
			[]error{ErrInvalidKey, ErrUnsupportedCurve}},
	}
	for _, c := range cases {
		for _, want := range c.want {
			if !errors.Is(c.err, want) {
				t.Errorf("%s: error = %v, want errors.Is(err, %v)", c.name, c.err, want)
			}
		}
		if errors.Is(c.err, ErrTooLarge) && !slices.Contains(c.want, ErrTooLarge) {
			t.Errorf("%s: error = %v satisfies ErrTooLarge but is not a ceiling violation", c.name, c.err)
		}
	}
}

// firstErr returns the error from a (value, error) call so it can be used in a
// table of cases.
func firstErr[T any](v T, err error) error { return err }

func BenchmarkParseWellKnownJWKs(b *testing.B) {
	doc := jwkSetOfKeys(MaxJWKSetKeys)
	for range b.N {
		if _, err := ParseWellKnownJWKs(doc); err != nil {
			b.Fatal(err)
		}
	}
}

// TestSizeMessageShape pins the sentence every size refusal uses. The standard
// library puts the fact first and the wrapped sentinel last; only a subtype
// definition (ErrAfterExp, ErrMissingKeyData) heads with its base sentinel.
// Every instance in this package follows the first shape.
func TestSizeMessageShape(t *testing.T) {
	// The domain sentinel varies (invalid key, malformed token, fetch failed);
	// the fact and the tail do not.
	ceiling := regexp.MustCompile(`^.+ is \d+ \w+, max \d+ \w+: .+ input too large$`)
	floor := regexp.MustCompile(`^.+ is \d+ \w+, min \d+ \w+: invalid key: key too small$`)
	cases := []struct {
		name    string
		err     error
		isFloor bool
	}{
		{"RSA modulus over the ceiling",
			firstErr(FromPublicKey(&rsa.PublicKey{N: oddOfBits(8192), E: 65537})), false},
		{"RSA modulus under the floor",
			firstErr(FromPublicKey(&rsa.PublicKey{N: oddOfBits(512), E: 65537})), true},
		{"octet key over the ceiling",
			firstErr(NewSharedSecret(make([]byte, MaxOctetKeyBytes+1), "big")), false},
		{"octet key under the floor",
			firstErr(NewSharedSecret([]byte("short"), "tiny")), true},
		{"token over the ceiling",
			firstErr(Decode(strings.Repeat("a", MaxTokenBytes+1))), false},
		{"JWK Set over the ceiling",
			firstErr(ParseWellKnownJWKs(jwkSetOfKeys(MaxJWKSetKeys + 1))), false},
	}
	for _, c := range cases {
		want := ceiling
		if c.isFloor {
			want = floor
		}
		if !want.MatchString(c.err.Error()) {
			t.Errorf("%s: message = %q, does not match %s", c.name, c.err.Error(), want)
		}
	}
}
