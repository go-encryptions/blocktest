// Package blocktest holds the test harness shared by the go-encryptions block
// cipher modules: known-answer vector files, the properties every 128-bit
// cipher.Block must have, and throughput benchmarks. It is meant to be imported
// from _test.go files only.
package blocktest

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// size is the block size of every cipher this package tests.
const size = 16

// NewCipher is a block cipher constructor, such as a module's NewCipher.
type NewCipher func(key []byte) (cipher.Block, error)

// Vector is one known-answer test. In and Out hold one or more consecutive
// 16-byte blocks, each enciphered independently (ECB).
type Vector struct{ Key, In, Out []byte }

// Unhex decodes s, failing the test if it is not hexadecimal.
func Unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hexadecimal %q: %v", s, err)
	}
	return b
}

// Scan reads the "Name = value" (Botan) and "NAME=value" (designers' KAT) lines
// of path and calls f with the decoded value of every Key, In, Out, KEY, PT and
// CT line. Other lines are ignored.
func Scan(t testing.TB, path string, f func(name string, val []byte)) {
	t.Helper()
	fh, err := os.Open(path)
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		name, val, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch name = strings.TrimSpace(name); name {
		case "Key", "In", "Out", "KEY", "PT", "CT":
			f(name, Unhex(t, strings.TrimSpace(val)))
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// ReadVectors parses a file of vectors, in Botan's "Key/In/Out" or the
// designers' "KEY/PT/CT" form. A vector ends at its output line; an input line
// stated once before several keys (ecb_vk) applies to each of them.
func ReadVectors(t testing.TB, path string) []Vector {
	t.Helper()
	var vs []Vector
	var cur Vector
	Scan(t, path, func(name string, b []byte) {
		switch name {
		case "Key", "KEY":
			cur = Vector{Key: b, In: cur.In}
		case "In", "PT":
			cur.In = b
		default: // Out, CT
			cur.Out = b
			vs = append(vs, cur)
		}
	})
	return vs
}

// CheckVectors enciphers and deciphers every vector of path, block by block. It
// fails if the file holds fewer than wantMin vectors, and returns how many it
// holds so that a caller may require an exact count.
func CheckVectors(t testing.TB, newCipher NewCipher, path string, wantMin int) int {
	t.Helper()
	vs := ReadVectors(t, path)
	if len(vs) < wantMin {
		t.Fatalf("%s: only %d vectors parsed, want at least %d", path, len(vs), wantMin)
	}
	sizes := map[int]int{}
	for _, v := range vs {
		sizes[len(v.Key)]++
		c, err := newCipher(v.Key)
		if err != nil {
			t.Fatalf("%s: key %x: %v", path, v.Key, err)
		}
		if len(v.In) == 0 || len(v.In)%size != 0 || len(v.In) != len(v.Out) {
			t.Fatalf("%s: bad vector lengths %d/%d", path, len(v.In), len(v.Out))
		}
		got := make([]byte, len(v.In))
		for o := 0; o < len(got); o += size {
			c.Encrypt(got[o:], v.In[o:])
		}
		if !bytes.Equal(got, v.Out) {
			t.Fatalf("%s: key %x: encrypt = %x, want %x", path, v.Key, got, v.Out)
		}
		for o := 0; o < len(got); o += size {
			c.Decrypt(got[o:], v.Out[o:])
		}
		if !bytes.Equal(got, v.In) {
			t.Fatalf("%s: key %x: decrypt = %x, want %x", path, v.Key, got, v.In)
		}
	}
	t.Logf("%s: %d vectors, by key length %v", path, len(vs), sizes)
	return len(vs)
}
