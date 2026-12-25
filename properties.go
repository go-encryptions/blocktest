package blocktest

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"slices"
	"strings"
	"testing"
)

// KeySizes calls newCipher with every key length from 0 to maxLen. A length in
// valid must give a 16-byte block cipher; any other must give a nil cipher and
// an E holding that length, whose message says "invalid key size".
func KeySizes[E interface {
	~int
	error
}](t testing.TB, newCipher NewCipher, maxLen int, valid ...int) {
	t.Helper()
	for n := 0; n <= maxLen; n++ {
		c, err := newCipher(make([]byte, n))
		if slices.Contains(valid, n) {
			if err != nil || c.BlockSize() != size {
				t.Fatalf("key %d: %v", n, err)
			}
			continue
		}
		var kse E
		if c != nil || !errors.As(err, &kse) || int(kse) != n {
			t.Fatalf("key %d: got %v, %v", n, c, err)
		}
		if !strings.Contains(err.Error(), "invalid key size") {
			t.Fatalf("key %d: error %q does not say invalid key size", n, err)
		}
	}
}

// MustPanic reports an error for every function that returns without panicking.
func MustPanic(t testing.TB, cases map[string]func()) {
	t.Helper()
	for name, f := range cases {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			f()
		}()
	}
}

// Panics requires Encrypt and Decrypt to panic on a short source or destination.
func Panics(t testing.TB, c cipher.Block) {
	t.Helper()
	MustPanic(t, map[string]func(){
		"enc short src": func() { c.Encrypt(make([]byte, size), make([]byte, size-1)) },
		"enc short dst": func() { c.Encrypt(make([]byte, size-1), make([]byte, size)) },
		"dec short src": func() { c.Decrypt(make([]byte, size), make([]byte, size-1)) },
		"dec short dst": func() { c.Decrypt(make([]byte, size-1), make([]byte, size)) },
	})
}

// InPlace requires Encrypt and Decrypt to work when dst is src.
func InPlace(t testing.TB, c cipher.Block) {
	t.Helper()
	pt := []byte("sixteen byte blk")
	want := make([]byte, size)
	c.Encrypt(want, pt)
	buf := bytes.Clone(pt)
	c.Encrypt(buf, buf)
	if !bytes.Equal(buf, want) {
		t.Fatalf("in-place encrypt = %x, want %x", buf, want)
	}
	c.Decrypt(buf, buf)
	if !bytes.Equal(buf, pt) {
		t.Fatalf("in-place decrypt = %x, want %x", buf, pt)
	}
}

// RoundTrip requires the first block of p to survive Encrypt then Decrypt, and
// Encrypt to be a function of the block alone.
func RoundTrip(t testing.TB, c cipher.Block, p []byte) {
	t.Helper()
	p = p[:size]
	ct, again, back := make([]byte, size), make([]byte, size), make([]byte, size)
	c.Encrypt(ct, p)
	c.Decrypt(back, ct)
	if !bytes.Equal(back, p) {
		t.Fatalf("round trip failed: %x -> %x -> %x", p, ct, back)
	}
	c.Encrypt(again, p)
	if !bytes.Equal(again, ct) {
		t.Fatalf("encrypt not deterministic: %x then %x", ct, again)
	}
}

// BlocksCipher is a cipher.Block with batch methods over whole blocks.
type BlocksCipher interface {
	cipher.Block
	EncryptBlocks(dst, src []byte)
	DecryptBlocks(dst, src []byte)
}

// AsBlocks returns c as a BlocksCipher, failing the test if it has no batch
// methods.
func AsBlocks(t testing.TB, c cipher.Block) BlocksCipher {
	t.Helper()
	bc, ok := c.(BlocksCipher)
	if !ok {
		t.Fatalf("%T has no EncryptBlocks/DecryptBlocks", c)
	}
	return bc
}

// CheckBlocks requires EncryptBlocks and DecryptBlocks to equal block-by-block
// Encrypt and Decrypt on src, a whole number of blocks, out of place and in
// place.
func CheckBlocks(t testing.TB, c BlocksCipher, src []byte) {
	t.Helper()
	n := len(src) / size
	want := make([]byte, len(src))
	for o := 0; o < len(src); o += size {
		c.Encrypt(want[o:], src[o:])
	}
	got := make([]byte, len(src))
	c.EncryptBlocks(got, src)
	if !bytes.Equal(got, want) {
		t.Fatalf("EncryptBlocks differs on %d blocks", n)
	}
	c.DecryptBlocks(got, want)
	if !bytes.Equal(got, src) {
		t.Fatalf("DecryptBlocks differs on %d blocks", n)
	}
	buf := bytes.Clone(src)
	c.EncryptBlocks(buf, buf)
	if !bytes.Equal(buf, want) {
		t.Fatalf("in-place EncryptBlocks differs on %d blocks", n)
	}
	c.DecryptBlocks(buf, buf)
	if !bytes.Equal(buf, src) {
		t.Fatalf("in-place DecryptBlocks differs on %d blocks", n)
	}
}

// Blocks runs CheckBlocks on 0 to maxBlocks blocks for every key length.
func Blocks(t testing.TB, newCipher NewCipher, maxBlocks int, keyLens ...int) {
	t.Helper()
	for _, keyLen := range keyLens {
		key := make([]byte, keyLen)
		for i := range key {
			key[i] = byte(i*7 + keyLen)
		}
		b, err := newCipher(key)
		if err != nil {
			t.Fatalf("key %d: %v", keyLen, err)
		}
		c := AsBlocks(t, b)
		for n := 0; n <= maxBlocks; n++ {
			src := make([]byte, size*n)
			for i := range src {
				src[i] = byte(i*31 + n)
			}
			CheckBlocks(t, c, src)
		}
	}
}

// BlocksPanics requires the batch methods to panic on a partial block or a
// short destination.
func BlocksPanics(t testing.TB, c BlocksCipher) {
	t.Helper()
	MustPanic(t, map[string]func(){
		"enc partial block": func() { c.EncryptBlocks(make([]byte, 2*size), make([]byte, size+1)) },
		"enc short dst":     func() { c.EncryptBlocks(make([]byte, size), make([]byte, 2*size)) },
		"dec partial block": func() { c.DecryptBlocks(make([]byte, 2*size), make([]byte, size+1)) },
		"dec short dst":     func() { c.DecryptBlocks(make([]byte, size), make([]byte, 2*size)) },
	})
}

// BenchBlock measures Encrypt, or Decrypt if dec, one block at a time over a
// buffer of n bytes.
func BenchBlock(b *testing.B, c cipher.Block, n int, dec bool) {
	buf := make([]byte, n)
	b.SetBytes(int64(n))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for o := 0; o < n; o += size {
			if dec {
				c.Decrypt(buf[o:o+size], buf[o:o+size])
			} else {
				c.Encrypt(buf[o:o+size], buf[o:o+size])
			}
		}
	}
}

// BenchBlocks measures EncryptBlocks, or DecryptBlocks if dec, on one buffer of
// n bytes per call, the shape of `botan speed`.
func BenchBlocks(b *testing.B, c BlocksCipher, n int, dec bool) {
	f := c.EncryptBlocks
	if dec {
		f = c.DecryptBlocks
	}
	buf := make([]byte, n)
	b.SetBytes(int64(n))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f(buf, buf)
	}
}
