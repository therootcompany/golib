# pkctestkeys

Standard public test keys for JOSE/JWT work, so tests never have to generate
a key: RSA 1024, 2048, and 4096; EC P-256, P-384, and P-521; and the RFC 9421
Appendix B.1.4 Ed25519 test key.

The RSA and EC vectors are published in
[RFC 9500](https://www.rfc-editor.org/rfc/rfc9500.html); the Ed25519 key in
[RFC 9421](https://datatracker.ietf.org/doc/html/rfc9421#name-example-ed25519-test-key).
They carry the Revised BSD licence ([LICENSE](LICENSE)) and are public by
design - never use them for anything real.

One encoding per key: PEM (PKCS#1 for RSA, SEC1 for EC, PKCS#8 for Ed25519).
Public keys are derived from the private fixtures.

```go
import "github.com/therootcompany/golib/3p/pkctestkeys"

key := pkctestkeys.RSA2048()          // parsed *rsa.PrivateKey
pem := pkctestkeys.RSA4096PEM()       // PEM bytes for file/PEM parser tests
seed := pkctestkeys.Ed25519Seed()     // 32-byte RFC 9421 seed
```
