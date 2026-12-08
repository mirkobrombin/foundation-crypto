# crypto

Cryptography for Foundation programs on Linux, done by OpenSSL's libcrypto (3.2 or newer) through a
small C file. Keys and plaintext pass through buffers that are wiped before they are freed.

| Area | Functions |
| --- | --- |
| Key derivation | `Hkdf` (HKDF-SHA-256), `Argon2id` |
| Authenticated encryption | `Seal`, `Open` (ChaCha20-Poly1305), `SealX`, `OpenX` (XChaCha20-Poly1305), `SealGCM`, `OpenGCM` (AES-128-GCM or AES-256-GCM by key size) |
| Message authentication | `HmacSha1`, `Sha1` (HMAC-SHA1, as STUN and SRTP require) |
| Legacy digests | `Md5`, for protocols and devices that require it |
| Block cipher | `EncryptCBC`, `DecryptCBC` (AES, no padding), `CryptCTR` (AES counter mode) |
| P-256 | `NewP256Key`, `P256KeyOf`, `P256Key.Sign`, `P256Key.Agree`, `VerifyP256`, `ValidP256Point` |
| Curve25519 | `NewEd25519Key`, `Ed25519KeyOf`, `Ed25519Key.Sign`, `VerifyEd25519`, `NewX25519Key`, `X25519KeyOf`, `X25519Key.Agree` |
| Encodings | `MarshalP256Key`, `ParseP256Key` (RFC 5915 EC private keys), `SignatureDER`, `SignatureParts` |
| Randomness | `Random` |

Failures come back as `Error`: `Invalid` for an input of the wrong shape, `Refused` when a sealed
message or a signature does not check out, `Failed` when the library fails. `Describe` turns one
into words.

## Use

```
dependency crypto ^0.1.2 registry foundation
```

```foundation
import crypto
import std.bytes

fn signed(digest bytes.Bytes) Result<own bytes.Bytes, crypto.Error> {
    const key = crypto.NewP256Key() else error {
        return .Err(error)
    }
    const signature = key.Sign(digest) else error {
        return .Err(error)
    }
    crypto.SignatureDER(signature)
}
```

The outputs match Go's `golang.org/x/crypto` and standard library byte for byte where they are
deterministic: HKDF, Argon2id, both AEADs, AES-CBC, AES-CTR, ECDH and the key encoding. `ParseP256Key`
fails with the messages of Go's `x509.ParseECPrivateKey`, without the detail of the ASN.1 error.

## Tests

`testdata/vectors.txt` is written by the Go program in `gen` from Go's implementations. The
signature test also writes what it signed to the file `CRYPTO_REPORT` names, for Go to check:

```sh
foundationc package resolve .
CRYPTO_REPORT=$PWD/report.txt foundationc test .
(cd gen && go run . check) < report.txt
```

The build needs the development files of OpenSSL.

## License

MIT OR Apache-2.0.
