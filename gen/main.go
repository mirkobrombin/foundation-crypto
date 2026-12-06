// gen writes reference vectors for the tests with Go's implementations.
// usage: go run ./gen > testdata/vectors.txt
//
//	go run ./gen check < report.txt
package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

func h(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func seq(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i*7)
	}
	return b
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "check" {
		check()
		return
	}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	p := func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) }

	for _, c := range []struct {
		secret, salt, info []byte
		n                  int
	}{
		{seq(32, 1), nil, []byte("sinty-key data v1"), 32},
		{seq(32, 3), seq(16, 9), []byte("CTAP2 HMAC key"), 32},
		{seq(5, 1), seq(40, 2), []byte(""), 100},
		{nil, nil, []byte("x"), 64},
		{seq(80, 4), seq(80, 5), seq(70, 6), 255},
	} {
		k := make([]byte, c.n)
		io.ReadFull(hkdf.New(sha256.New, c.secret, c.salt, c.info), k)
		p("hkdf %s %s %s %d %s", h(c.secret), h(c.salt), h(c.info), c.n, h(k))
	}
	for _, c := range []struct {
		secret, salt []byte
		t, m         uint32
		l            uint8
		n            uint32
	}{
		{[]byte("123456"), seq(16, 1), 3, 64 * 1024, 1, 32},
		{seq(32, 7), seq(16, 2), 1, 1024, 1, 32},
		{[]byte("pw"), seq(8, 3), 2, 256, 4, 40},
		{nil, seq(16, 4), 1, 64, 1, 16},
	} {
		p("argon2id %s %s %d %d %d %d %s", h(c.secret), h(c.salt), c.t, c.m, c.l, c.n, h(argon2.IDKey(c.secret, c.salt, c.t, c.m, c.l, c.n)))
	}
	for _, c := range []struct{ plain, extra []byte }{
		{seq(0, 0), nil}, {seq(1, 1), nil}, {seq(64, 2), seq(10, 3)}, {seq(1000, 4), nil}, {seq(33, 5), seq(1, 6)},
	} {
		key, nonce, nx := seq(32, 11), seq(12, 12), seq(24, 13)
		a, _ := chacha20poly1305.New(key)
		x, _ := chacha20poly1305.NewX(key)
		p("seal %s %s %s %s %s", h(key), h(nonce), h(c.plain), h(c.extra), h(a.Seal(nil, nonce, c.plain, c.extra)))
		p("sealx %s %s %s %s %s", h(key), h(nx), h(c.plain), h(c.extra), h(x.Seal(nil, nx, c.plain, c.extra)))
	}
	for _, n := range []int{16, 32} {
		for _, size := range []int{0, 16, 64} {
			key, iv, data := seq(n, 21), seq(16, 22), seq(size, 23)
			b, _ := aes.NewCipher(key)
			enc := make([]byte, size)
			cipher.NewCBCEncrypter(b, iv).CryptBlocks(enc, data)
			p("cbc %s %s %s %s", h(key), h(iv), h(data), h(enc))
		}
	}
	for _, n := range []int{16, 32} {
		for _, size := range []int{0, 5, 16, 100} {
			key, iv, data := seq(n, 24), seq(16, 25), seq(size, 26)
			if size == 100 {
				iv = append(bytes.Repeat([]byte{0xff}, 15), 0xfe)
			}
			b, _ := aes.NewCipher(key)
			enc := make([]byte, size)
			cipher.NewCTR(b, iv).XORKeyStream(enc, data)
			p("ctr %s %s %s %s", h(key), h(iv), h(data), h(enc))
		}
	}
	for i := 0; i < 4; i++ {
		k, _ := ecdh.P256().GenerateKey(rand.Reader)
		peer, _ := ecdh.P256().GenerateKey(rand.Reader)
		z, _ := k.ECDH(peer.PublicKey())
		p("ecdh %s %s %s %s", h(k.Bytes()), h(k.PublicKey().Bytes()), h(peer.PublicKey().Bytes()), h(z))
	}
	for i := 0; i < 4; i++ {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		digest := sha256.Sum256(seq(10+i, byte(i)))
		r, s, _ := ecdsa.Sign(rand.Reader, k, digest[:])
		sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		der, _ := x509.MarshalECPrivateKey(k)
		asn, _ := ecdsa.SignASN1(rand.Reader, k, digest[:])
		pt := append([]byte{4}, append(k.X.FillBytes(make([]byte, 32)), k.Y.FillBytes(make([]byte, 32))...)...)
		p("ecdsa %s %s %s %s %s %s", h(k.D.FillBytes(make([]byte, 32))), h(pt), h(digest[:]), h(sig), h(der), h(asn))
	}
	for _, c := range []struct{ plain, extra []byte }{
		{seq(0, 0), nil}, {seq(1, 1), nil}, {seq(64, 2), seq(10, 3)}, {seq(1000, 4), nil},
	} {
		key, nonce := seq(32, 31), seq(12, 32)
		b, _ := aes.NewCipher(key)
		g, _ := cipher.NewGCM(b)
		p("gcm %s %s %s %s %s", h(key), h(nonce), h(c.plain), h(c.extra), h(g.Seal(nil, nonce, c.plain, c.extra)))
	}
	for _, c := range []struct{ plain, extra []byte }{
		{seq(0, 0), nil}, {seq(1, 1), nil}, {seq(64, 2), seq(10, 3)}, {seq(1000, 4), nil},
	} {
		key, nonce := seq(16, 61), seq(12, 62)
		b, _ := aes.NewCipher(key)
		g, _ := cipher.NewGCM(b)
		p("gcm128 %s %s %s %s %s", h(key), h(nonce), h(c.plain), h(c.extra), h(g.Seal(nil, nonce, c.plain, c.extra)))
	}
	for i, n := range []int{0, 1, 63, 64, 65, 1000} {
		key, msg := seq(4+i*15, byte(70+i)), seq(n, byte(80+i))
		m := hmac.New(sha1.New, key)
		m.Write(msg)
		p("hmacsha1 %s %s %s", h(key), h(msg), h(m.Sum(nil)))
	}
	for i := 0; i < 4; i++ {
		seed, msg := seq(32, byte(i*5+1)), seq(10*i, 2)
		k := ed25519.NewKeyFromSeed(seed)
		p("ed25519 %s %s %s %s", h(seed), h(k.Public().(ed25519.PublicKey)), h(msg), h(ed25519.Sign(k, msg)))
	}
	for i := 0; i < 4; i++ {
		k, _ := ecdh.X25519().NewPrivateKey(seq(32, byte(40+i)))
		peer, _ := ecdh.X25519().NewPrivateKey(seq(32, byte(50+i)))
		z, _ := k.ECDH(peer.PublicKey())
		p("x25519 %s %s %s %s", h(k.Bytes()), h(k.PublicKey().Bytes()), h(peer.PublicKey().Bytes()), h(z))
	}
	{
		k, _ := ecdh.X25519().NewPrivateKey(seq(32, 40))
		low, _ := ecdh.X25519().NewPublicKey(make([]byte, 32))
		_, err := k.ECDH(low)
		p("x25519low %s", strings.ReplaceAll(err.Error(), " ", "_"))
	}
	small := new(big.Int).SetInt64(5)
	k := new(ecdsa.PrivateKey)
	k.Curve = elliptic.P256()
	k.D = small
	k.X, k.Y = elliptic.P256().ScalarBaseMult(small.FillBytes(make([]byte, 32)))
	der, _ := x509.MarshalECPrivateKey(k)
	p("sec1 %s %s", h(small.FillBytes(make([]byte, 32))), h(der))
	for _, bad := range []string{"300402010204", "3003020102", "30770201010420" + strings.Repeat("ff", 32) + "a00a06082a8648ce3d030107", "302502010104200000000000000000000000000000000000000000000000000000000000000001", "30310201010420" + strings.Repeat("01", 32) + "a00b06092b2403030208010107"} {
		raw, _ := hex.DecodeString(bad)
		_, err := x509.ParseECPrivateKey(raw)
		e := "ok"
		if err != nil {
			e = err.Error()
		}
		p("parse %s %s", bad, strings.ReplaceAll(e, " ", "_"))
	}
}

// check reads lines "verify POINT DIGEST SIG" and "asn POINT DIGEST DER"
// made by the Foundation side and says whether Go accepts each.
func check() {
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Fields(in.Text())
		if len(f) != 4 {
			continue
		}
		pt, _ := hex.DecodeString(f[1])
		d, _ := hex.DecodeString(f[2])
		s, _ := hex.DecodeString(f[3])
		x, y := elliptic.Unmarshal(elliptic.P256(), pt)
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
		ok := false
		switch f[0] {
		case "verify":
			ok = ecdsa.Verify(pub, d, new(big.Int).SetBytes(s[:32]), new(big.Int).SetBytes(s[32:]))
		case "asn":
			ok = ecdsa.VerifyASN1(pub, d, s)
		case "der":
			k, err := x509.ParseECPrivateKey(s)
			ok = err == nil && k.X.Cmp(x) == 0 && k.Y.Cmp(y) == 0
		}
		fmt.Println(f[0], ok)
	}
}
