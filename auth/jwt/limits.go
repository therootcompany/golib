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
	"crypto/rsa"
	"fmt"
)

// Key and token size bounds.
//
// The bounds are package-level constants with no per-Signer or per-Verifier
// override: a Verifier holding keys from several sources can only trust one
// ceiling.
//
// RSA cost grows with the modulus. Measured (Go 1.26, Apple silicon): a
// signature verifies in 0.26 ms at 4096 bits, 11.5 ms at 32768 bits, and 9.4 s
// at 1048576 bits. Parsing a private key is worse - the CRT precomputation runs
// before validation, so a bogus key burns seconds before the error.
//
// go-jose fixed the same hole in 4.1.6 (CVE-2026-116587) by capping the modulus
// at 4096 bits and checking p * q == n before precomputing.
const (
	// RSA "n" (RFC 7518 §3.1), in bytes.
	MinRSAModulusBytes = 128 // 1024 bits: the smallest key we accept
	MaxRSAModulusBytes = 512 // 4096 bits: the largest key in real-world use
	// A prime factor of n is at most half of n, plus one byte for the
	// length difference between p and q.
	MaxRSAPrimeBytes = MaxRSAModulusBytes/2 + 1

	// HMAC shared secret ("oct" key, RFC 7517 §8.3, RFC 7518 §3.1).
	MinOctetKeyBytes = 16
	MaxOctetKeyBytes = 4096

	// Compact JWS/JWT (RFC 7515 §7.1). Real documents here are a few KiB; 1 MiB
	// matches MaxJWKSetBytes and keyfetch's body cap, so there is one ceiling
	// instead of three that drift.
	MaxTokenBytes     = 1 << 20
	MaxSignatureBytes = 1 << 10 // twice the widest signature MaxRSAModulusBytes permits

	// JWK Set (RFC 7517 §5).
	MaxJWKSetKeys = 1024
	// Largest JWK Set document: 1024 of the smallest allowed RSA keys is about
	// 218 KiB. Same ceiling as keyfetch's response-body cap.
	MaxJWKSetBytes = 1 << 20

	// Largest PEM or DER file holding a single key; a 4096-bit PKCS#8 private key
	// is under 2 KiB.
	MaxEncodedKeyBytes = 16 << 10
)

// What the stdlib already guarantees. These checks are kept for earlier failure
// and for sentinel errors that name the kid and the algorithm, not because Go
// leaves them open:
//
//   - RSA minimum size: rsa.checkPublicKeySize runs on every Sign, Verify, and
//     Encrypt. GODEBUG=rsa1024min=0 relaxes it; our floor does not.
//   - d < n and p * q == n: rsa.Validate() checks both, but in Go 1.26
//     Validate() *is* precompute(), so the cheap identity checks have to run
//     first - on a 1 Mbit key the CRT precomputation costs 7.4 s before the
//     error surfaces.
//   - EC point validity: ecdsa.Verify and ecdsa.ParseUncompressedPublicKey
//     reject an off-curve or out-of-range point - but crypto/ed25519 *panics*
//     on a key of the wrong length, so the Ed25519 width checks are
//     load-bearing rather than redundant.
//   - FIPS builds raise the RSA floor to 2048 bits and require an even modulus;
//     both are compatible with the 4096-bit ceiling.
//
// limits_test.go asserts these, so a future Go release fails loudly instead of
// quietly narrowing the bounds.

// tooLarge names a ceiling violation. The message says what, how big, and the
// ceiling; the chain satisfies the domain sentinel and ErrTooLarge.
func tooLarge(base error, what string, got, limit int, unit string) error {
	return fmt.Errorf("%s is %d %s, max %d %s: %w: %w", what, got, unit, limit, unit, base, ErrTooLarge)
}

// tooSmall names a floor violation. It takes no domain base because every floor
// in limits.go is a key floor: ErrKeyTooSmall already heads with ErrInvalidKey
// ("invalid key: key too small"), so passing the domain again would print it
// twice. The chain is ErrKeyTooSmall -> ErrInvalidKey, and never ErrTooLarge.
func tooSmall(what string, got, limit int, unit string) error {
	return fmt.Errorf("%s is %d %s, min %d %s: %w", what, got, unit, limit, unit, ErrKeyTooSmall)
}

// checkPublicKeySize enforces the bounds above on a Go public key, measuring
// lengths only - no modular arithmetic - so it is safe on untrusted material.
func checkPublicKeySize(pub crypto.PublicKey) error {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if key.N == nil {
			return fmt.Errorf("RSA public key: %w", ErrMissingKeyData)
		}
		size := key.Size()
		if size > MaxRSAModulusBytes {
			return tooLarge(ErrInvalidKey, "RSA modulus", size*8, MaxRSAModulusBytes*8, "bits")
		}
		if size < MinRSAModulusBytes {
			return tooSmall("RSA modulus", size*8, MinRSAModulusBytes*8, "bits")
		}
		// RFC 7518 §3.1: e is odd and at least 3. Stated here so a hand-built key
		// is held to the same rule as a JWK.
		if key.E < 3 || key.E&1 == 0 {
			return fmt.Errorf("RSA exponent %d, want an odd number at least 3: %w",
				key.E, ErrInvalidKey)
		}
		if key.E > 1<<31-1 {
			return fmt.Errorf("RSA exponent %d, max %d: %w",
				key.E, 1<<31-1, ErrInvalidKey)
		}
		return nil

	case *ecdsa.PublicKey:
		// The curve whitelist is the bound. crypto/ecdsa rejects a point that is
		// off the curve, but panics on a missing one.
		ci, err := ecInfo(key.Curve)
		if err != nil {
			return err
		}
		if key.X == nil || key.Y == nil {
			return fmt.Errorf("EC key %s: missing x or y: %w", ci.Crv, ErrMissingKeyData)
		}
		return nil

	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("Ed25519 public key is %d bytes, want %d: %w",
				len(key), ed25519.PublicKeySize, ErrInvalidKey)
		}
		return nil

	default:
		return fmt.Errorf("%T: %w", pub, ErrUnsupportedKeyType)
	}
}

// checkPrivateKeySize bounds a signing key. The public side is covered by
// [checkPublicKeySize]; this adds what only a private key carries: the
// exponent d, the RSA prime factors, and the Ed25519 seed.
func checkPrivateKeySize(signer crypto.Signer) error {
	if signer == nil {
		return fmt.Errorf("signing key: %w", ErrNoSigningKey)
	}
	// Ed25519's Public() copies priv[32:]: it panics below 32 bytes and returns
	// an all-zero public key at exactly 32, so a short private key cannot be
	// caught from the public side.
	if priv, ok := signer.(ed25519.PrivateKey); ok {
		if len(priv) != ed25519.PrivateKeySize {
			return fmt.Errorf("Ed25519 private key is %d bytes, want %d: %w",
				len(priv), ed25519.PrivateKeySize, ErrInvalidKey)
		}
	}
	if err := checkPublicKeySize(signer.Public()); err != nil {
		return err
	}
	if priv, ok := signer.(*rsa.PrivateKey); ok {
		if priv.D == nil {
			return fmt.Errorf("RSA private key: %w", ErrMissingKeyData)
		}
		if priv.D.BitLen() > MaxRSAModulusBytes*8 {
			return tooLarge(ErrInvalidKey, "RSA private exponent", priv.D.BitLen(), MaxRSAModulusBytes*8, "bits")
		}
		for i, p := range priv.Primes {
			if p == nil {
				// Precompute() and encodePrivate dereference every factor.
				return fmt.Errorf("RSA private key prime %d: %w", i, ErrMissingKeyData)
			}
			if p.BitLen() > MaxRSAPrimeBytes*8 {
				return tooLarge(ErrInvalidKey, "RSA prime factor", p.BitLen(), MaxRSAPrimeBytes*8, "bits")
			}
		}
		return nil
	}
	if priv, ok := signer.(*ecdsa.PrivateKey); ok {
		if _, err := ecInfo(priv.Curve); err != nil {
			return err
		}
		if priv.D == nil {
			return fmt.Errorf("EC private key: %w", ErrMissingKeyData)
		}
		return nil
	}
	return nil
}

// checkOctetKeySize bounds an HMAC shared secret.
func checkOctetKeySize(secret []byte) error {
	if len(secret) == 0 {
		return fmt.Errorf("HMAC secret: %w", ErrNoSigningKey)
	}
	if len(secret) < MinOctetKeyBytes {
		return tooSmall("HMAC secret", len(secret), MinOctetKeyBytes, "bytes")
	}
	if len(secret) > MaxOctetKeyBytes {
		return tooLarge(ErrInvalidKey, "HMAC secret", len(secret), MaxOctetKeyBytes, "bytes")
	}
	return nil
}
