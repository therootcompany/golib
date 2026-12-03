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

// Key and token size bounds. RSA cost grows with the modulus, and the modulus
// is attacker-chosen - it arrives in a JWKS body, a key file, or a kid lookup -
// so every request pays for it. Measured on Xeon Gold 6244: verifying one
// signature takes 0.031 ms at 2048 bits, 0.249 ms at 4096, 1.02 ms at 8192, and
// 4.06 ms at 16384 - 130× the work per request from one extra line in a JWKS.
// Only MaxRSAModulusBits is exported; the error names every other ceiling when
// it is exceeded.
const (
	// RSA "n" (RFC 7518 §3.1), in bits.
	minRSAModulusBits = 1024

	// HMAC shared secret ("oct" key, RFC 7517 §8.3, RFC 7518 §3.1). 128 bits is
	// the shortest secret we will sign with: 64 bits is within reach of offline
	// brute force. The ceiling is a sanity bound rather than a cost one - HMAC
	// hashes a key longer than the block size once, at construction - it keeps
	// the input finite.
	minOctetKeyBytes = 16 // 128 bits
	maxOctetKeyBytes = 4096

	// Compact JWS/JWT (RFC 7515 §7.1), one ceiling on the whole document. 16 KiB
	// is the transport ceiling - an HTTP/2 frame is at most 16,384 bytes
	// (RFC 7540 §6.5) - so a bigger token cannot reach a request at all.
	maxTokenBytes = 16 << 10

	// JWK Set (RFC 7517 §5).
	maxJWKSetKeys  = 512
	maxJWKSetBytes = 512 << 10
)

// MaxRSAModulusBits is the largest RSA modulus accepted, in bits. It is a
// variable so operators with legitimately bigger keys can raise it - at
// startup, before any key is parsed. Values under 1024 reject every RSA key.
var MaxRSAModulusBits = 4096

// maxRSAModulusBytes is the byte ceiling on the encoded "n" before it becomes a
// big.Int; a PKCS#1 v15 signature is exactly the modulus width.
func maxRSAModulusBytes() int { return MaxRSAModulusBits / 8 }

// maxRSAPrimeBits bounds a prime factor of n: at most half the modulus, plus a
// byte for the length difference between p and q.
func maxRSAPrimeBits() int { return MaxRSAModulusBits/2 + 8 }

// maxSigningInputBytes is the token ceiling minus room for the '.' and the
// base64url signature, so a token this package signs is one it can read back.
func maxSigningInputBytes() int {
	sig := maxRSAModulusBytes()
	return maxTokenBytes - 1 - (sig+2)/3*4
}

// The floors are the standard library's - RSA size, tiny or even exponents,
// off-curve points - so only the ceilings are checked here.

// tooLarge names a ceiling violation: what, how big, the ceiling, then the
// sentinel.
func tooLarge(base error, what string, got, limit int, unit string) error {
	return fmt.Errorf("%s is %d %s, max %d %s: %w", what, got, unit, limit, unit, base)
}

// tooSmall names a floor violation. Every floor here is a key floor, so the
// base is ErrKeyTooSmall, which already wraps ErrInvalidKey.
func tooSmall(what string, got, limit int, unit string) error {
	return fmt.Errorf("%s is %d %s, min %d %s: %w", what, got, unit, limit, unit, ErrKeyTooSmall)
}

// ecHasPoint reports whether an ECDSA public key carries a point. Bytes()
// panics on a nil point and no accessor exists, so the deprecated fields are
// the only safe read.
func ecHasPoint(pub *ecdsa.PublicKey) bool {
	return pub.X != nil && pub.Y != nil //nolint:staticcheck // SA1019: read-only guard; no accessor exists
}

// ecHasScalar, same reasoning: PrivateKey.Bytes panics when D is nil.
func ecHasScalar(priv *ecdsa.PrivateKey) bool {
	return priv.D != nil //nolint:staticcheck // SA1019: read-only guard; no accessor exists
}

// checkPublicKeySize measures lengths only - no modular arithmetic - so it is
// safe on attacker-chosen material.
func checkPublicKeySize(pub crypto.PublicKey) error {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if key.N == nil {
			return fmt.Errorf("RSA public key: %w", ErrMissingKeyData)
		}
		size := key.Size() * 8
		if size > MaxRSAModulusBits {
			return tooLarge(ErrInvalidKey, "RSA modulus", size, MaxRSAModulusBits, "bits")
		}
		if size < minRSAModulusBits {
			return tooSmall("RSA modulus", size, minRSAModulusBits, "bits")
		}
		// Exponent bounds are the standard library's job.
		return nil

	case *ecdsa.PublicKey:
		// The curve whitelist is the bound. crypto/ecdsa rejects a point that is
		// off the curve, but panics on a missing one.
		ci, err := ecInfo(key.Curve)
		if err != nil {
			return err
		}
		if !ecHasPoint(key) {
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

// checkPrivateKeySize bounds what only a private key carries: the exponent d,
// the RSA prime factors, and the Ed25519 seed.
func checkPrivateKeySize(signer crypto.Signer) error {
	if signer == nil {
		return fmt.Errorf("signing key: %w", ErrNoSigningKey)
	}
	// Public() panics below 32 bytes and zero-pads above it, so a short private
	// key cannot be caught from the public side; the length check must come first.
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
		if priv.D.BitLen() > MaxRSAModulusBits {
			return tooLarge(ErrInvalidKey, "RSA private exponent", priv.D.BitLen(), MaxRSAModulusBits, "bits")
		}
		for i, p := range priv.Primes {
			if p == nil {
				// Precompute() and encodePrivate dereference every factor.
				return fmt.Errorf("RSA private key prime %d: %w", i, ErrMissingKeyData)
			}
			if p.BitLen() > maxRSAPrimeBits() {
				return tooLarge(ErrInvalidKey, "RSA prime factor", p.BitLen(), maxRSAPrimeBits(), "bits")
			}
		}
		return nil
	}
	if priv, ok := signer.(*ecdsa.PrivateKey); ok {
		if _, err := ecInfo(priv.Curve); err != nil {
			return err
		}
		if !ecHasScalar(priv) {
			return fmt.Errorf("EC private key: %w", ErrMissingKeyData)
		}
		return nil
	}
	return nil
}

func checkOctetKeySize(secret []byte) error {
	if len(secret) == 0 {
		return fmt.Errorf("HMAC secret: %w", ErrNoSigningKey)
	}
	if len(secret) < minOctetKeyBytes {
		return tooSmall("HMAC secret", len(secret), minOctetKeyBytes, "bytes")
	}
	if len(secret) > maxOctetKeyBytes {
		return tooLarge(ErrInvalidKey, "HMAC secret", len(secret), maxOctetKeyBytes, "bytes")
	}
	return nil
}
