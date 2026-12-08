package pipeline

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// cbcFirstBlock is the first block of AES-CBC over in under key and iv, as a program that
// copied the key and IV from where they are published writes it.
func cbcFirstBlock(t *testing.T, key, iv, in string) []byte {
	t.Helper()
	blk, err := aes.NewCipher([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 16)
	cipher.NewCBCEncrypter(blk, []byte(iv)).CryptBlocks(out, []byte(in)[:16])
	return out
}

// The set encrypted finds a string under the example keys and IVs that code copies:
// keys seen in malware (Tycoon 2FA, Nimbus Manticore: 1234567890123456 with the IV
// abcdefghijklmnop), the OpenSSL wiki's EVP example, the PyCrypto README, Go's
// crypto/cipher examples and the most copied Java AES answer on Stack Overflow.
func TestEncryptedFindsPublishedExampleKeys(t *testing.T) {
	in := "VirtualAllocExNuma"
	ps, err := sets.Expand("encrypted")
	if err != nil {
		t.Fatal(err)
	}
	var all [][]byte
	for _, p := range ps {
		if !bytes.HasPrefix([]byte(p), []byte("aes(")) {
			continue
		}
		pl, err := Resolve(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		outs, _ := pl.Run([]byte(in))
		for _, o := range outs {
			all = append(all, o.Pattern.Value)
		}
	}
	found := func(want []byte) bool {
		for _, v := range all {
			if bytes.HasPrefix(v, want) {
				return true
			}
		}
		return false
	}
	zero := string(make([]byte, 16))
	for _, c := range []struct{ what, key, iv string }{
		{"Tycoon 2FA, Nimbus Manticore", "1234567890123456", "abcdefghijklmnop"},
		{"OpenSSL wiki EVP example", "01234567890123456789012345678901", "0123456789012345"},
		{"PyCrypto README", "This is a key123", "This is an IV456"},
		{"Go crypto/cipher examples", "change this pass", zero},
		{"Go crypto/cipher examples, AES-256", "change this password to a secret", zero},
		{"Stack Overflow Java AES answer", "Bar12345Bar12345", zero},
	} {
		if !found(cbcFirstBlock(t, c.key, c.iv, in)) {
			t.Errorf("%s: no pattern for AES-CBC under the key %q and the IV %q", c.what, c.key, c.iv)
		}
	}
}

// The passwords are the top ten of the SecLists list of the most used passwords of 2025.
func TestCommonPasswordsHoldTheTopTen(t *testing.T) {
	have := map[string]bool{}
	for _, c := range transform.CommonKeys {
		if c.Password {
			have[c.Key] = true
		}
	}
	for _, p := range []string{"123456", "admin", "12345678", "123456789", "12345", "password", "Aa123456", "1234567890", "Pass@123", "admin123"} {
		if !have[p] {
			t.Errorf("the common passwords lack %q", p)
		}
	}
}
