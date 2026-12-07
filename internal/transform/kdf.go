package transform

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"strings"
)

// Keys derived from a password. Code that encrypts under a password rarely uses its bytes
// as the key: it hashes the password first, with whatever its library does by default. A
// derivation is here when it is such a default and takes nothing but the password: no
// salt, no iteration count to guess. The ciphertext of a string under a common password is
// then as fixed as under the password itself.

const (
	refRFC1321     = "https://www.rfc-editor.org/rfc/rfc1321"
	refFIPS180     = "https://csrc.nist.gov/pubs/fips/180-4/upd1/final"
	refCAPIDerive  = "https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptderivekey"
	refEVPBytesKey = "https://docs.openssl.org/master/man3/EVP_BytesToKey/"
)

// KDF describes one value of the kdf parameter of a cipher.
type KDF struct {
	Name string `json:"name"`
	Desc string `json:"description"`
	Ref  string `json:"reference"`
}

// KDFs lists the values the kdf parameter of a cipher takes.
var KDFs = []KDF{
	{"none", "The key is used as it is (the default).", ""},
	{"md5", "The MD5 digest of the password, cut to the key size: a key of up to 128 bits.", refRFC1321},
	{"sha1", "The SHA-1 digest of the password, cut to the key size: the first 16 bytes for AES-128.", refFIPS180},
	{"sha256", "The SHA-256 digest of the password, cut to the key size: a 256-bit key, and for a cipher with several key sizes each of them, the first 16 bytes for AES-128 and the first 24 for AES-192 (bits= names one).", refFIPS180},
	{"capi", "Windows CryptDeriveKey over the MD5 and the SHA-1 of the password (tags capimd5, capisha1), as CryptHashData and CryptDeriveKey give with the enhanced and AES providers: the digest cut to the key size for RC4, DES and two-key Triple DES, and stretched through two more digests for three-key Triple DES and every AES key. " +
		"For rc4, des, des3 and aes; RC4 keys are 128 bits. The 40-bit keys of the base provider are not covered.", refCAPIDerive},
	{"evp", "OpenSSL EVP_BytesToKey over MD5 and over SHA-256 (tags evpmd5, evpsha256), one round, no salt: what `openssl enc -nosalt -k` does, MD5 before OpenSSL 1.1.0 and SHA-256 since. In every mode that takes an IV, it is the one the same derivation gives, not zero. " +
		"For rc4, des, des3, aes and blowfish; RC4 and Blowfish keys are 128 bits.", refEVPBytesKey},
	{"all", "Every derivation above.", ""},
}

func kdfNames() []string {
	out := make([]string, len(KDFs))
	for i, k := range KDFs {
		out[i] = k.Name
	}
	return out
}

func kdfRefs() map[string]string {
	out := map[string]string{}
	for _, k := range KDFs {
		if k.Ref != "" {
			out[k.Name] = k.Ref
		}
	}
	return out
}

func digestMD5(b []byte) []byte    { h := md5.Sum(b); return h[:] }
func digestSHA1(b []byte) []byte   { h := sha1.Sum(b); return h[:] }
func digestSHA256(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// derivation is one way from a password to a key.
type derivation struct {
	group, tag string
	// only names the ciphers the derivation is for, when the library it belongs to does not
	// have every cipher; empty for any cipher.
	only string
	// size is the length of the one key a plain digest gives, 0 for a derivation that
	// gives a key of any length.
	size int
	// derive returns a key of n bytes and, when iv is not 0, an IV of that many bytes; a
	// nil IV stands for the all-zero one.
	derive func(cipherID string, password []byte, n, iv int) (key, ivBytes []byte)
}

func (d derivation) covers(cipherID string) bool {
	return d.only == "" || strings.Contains(","+d.only+",", ","+cipherID+",")
}

func plainDigest(name string, size int, h func([]byte) []byte) derivation {
	return derivation{group: name, tag: name, size: size, derive: func(_ string, pw []byte, n, _ int) ([]byte, []byte) { return h(pw)[:n], nil }}
}

// capiDerive is CryptDeriveKey: the first n bytes of the digest, or of the digests of two
// 64-byte buffers, 0x36 and 0x5c repeated, each XORed with the digest. The second form is
// for a key longer than the digest and for every AES key, the 128-bit one too: the vectors
// in Wine's rsaenh tests, taken from Windows, settle which cipher gets which.
func capiDerive(h func([]byte) []byte) func(string, []byte, int, int) ([]byte, []byte) {
	return func(cipherID string, pw []byte, n, _ int) ([]byte, []byte) {
		d := h(pw)
		if n <= len(d) && cipherID != "aes" {
			return d[:n], nil
		}
		var out []byte
		for _, fill := range []byte{0x36, 0x5c} {
			buf := make([]byte, 64)
			for i := range buf {
				buf[i] = fill
				if i < len(d) {
					buf[i] ^= d[i]
				}
			}
			out = append(out, h(buf)...)
		}
		if n > len(out) {
			return nil, nil
		}
		return out[:n], nil
	}
}

// evpDerive is EVP_BytesToKey with one round and no salt: D1 = H(password),
// Di = H(Di-1 || password); the key is the first bytes of D1 D2 …, the IV the next.
func evpDerive(h func([]byte) []byte) func(string, []byte, int, int) ([]byte, []byte) {
	return func(_ string, pw []byte, n, iv int) ([]byte, []byte) {
		var out, d []byte
		for len(out) < n+iv {
			d = h(append(append([]byte(nil), d...), pw...))
			out = append(out, d...)
		}
		if iv == 0 {
			return out[:n], nil
		}
		return out[:n], out[n : n+iv]
	}
}

const (
	capiCiphers = "rc4,des,des3,aes"
	evpCiphers  = "rc4,des,des3,aes,blowfish"
)

var derivations = []derivation{
	plainDigest("md5", md5.Size, digestMD5),
	plainDigest("sha1", sha1.Size, digestSHA1),
	plainDigest("sha256", sha256.Size, digestSHA256),
	{group: "capi", tag: "capimd5", only: capiCiphers, derive: capiDerive(digestMD5)},
	{group: "capi", tag: "capisha1", only: capiCiphers, derive: capiDerive(digestSHA1)},
	{group: "evp", tag: "evpmd5", only: evpCiphers, derive: evpDerive(digestMD5)},
	{group: "evp", tag: "evpsha256", only: evpCiphers, derive: evpDerive(digestSHA256)},
}

// sizes lists the key lengths one derivation gives for a cipher: for a plain digest every
// length the digest fills, as code that cuts SHA-256 to an AES-128 key is as common as
// code that uses all of it; for the others every length the cipher takes.
func (d derivation) sizes(ks keySizes) []int {
	if d.size == 0 {
		if ks.fixed == nil {
			return []int{ks.nominal}
		}
		return ks.fixed
	}
	if ks.fixed == nil {
		if d.size >= ks.min && d.size <= ks.max {
			return []int{d.size}
		}
		return nil
	}
	var out []int
	for _, n := range ks.fixed {
		if n <= d.size {
			out = append(out, n)
		}
	}
	return out
}
