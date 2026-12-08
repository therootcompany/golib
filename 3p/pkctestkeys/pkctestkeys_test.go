package pkctestkeys

import "testing"

func TestFixturesParse(t *testing.T) {
	_ = RSA1024()
	_ = RSA2048()
	_ = RSA4096()
	_ = EC256()
	_ = EC384()
	_ = EC521()
	_ = Ed25519()
	_ = Ed25519Seed()
}
