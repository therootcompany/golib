# pkctestkeys

Standard public test keys for JOSE/JWT work, so tests never have to generate
a key: RSA 1024, 2048, and 4096; EC P-256, P-384, and P-521; and the RFC 9421
Ed25519 example seed.

The vectors are published in
[RFC 9500](https://www.rfc-editor.org/rfc/rfc9500.html) and carry the Revised
BSD licence ([LICENSE](LICENSE)). They are public by design - never use them
for anything real.

One encoding per key: PEM (PKCS#1 for RSA, SEC1 for EC) and raw hex for the
Ed25519 seed. Public keys are derived from the private fixtures.

```go
import "github.com/therootcompany/golib/3p/pkctestkeys"

key := pkctestkeys.RSA2048()          // parsed *rsa.PrivateKey
pem := pkctestkeys.RSA4096PEM()       // PEM bytes for file/PEM parser tests
seed := pkctestkeys.Ed25519Seed()     // 32-byte RFC 9421 seed
```
