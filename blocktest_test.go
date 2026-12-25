package blocktest

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// recorder is a testing.TB that keeps failures instead of failing.
type recorder struct {
	testing.TB
	msgs []string
}

func (r *recorder) Helper()             {}
func (r *recorder) Logf(string, ...any) {}
func (r *recorder) Errorf(f string, a ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(f, a...))
}
func (r *recorder) Fatalf(f string, a ...any) {
	r.Errorf(f, a...)
	runtime.Goexit()
}

// fails runs f and requires a failure mentioning want.
func fails(t *testing.T, want string, f func(testing.TB)) {
	t.Helper()
	r := &recorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f(r)
	}()
	<-done
	if !strings.Contains(strings.Join(r.msgs, "\n"), want) {
		t.Errorf("failures %q do not mention %q", r.msgs, want)
	}
}

type keySizeError int

func (k keySizeError) Error() string { return fmt.Sprintf("invalid key size %d", int(k)) }

type vagueError int

func (vagueError) Error() string { return "no" }

func newAES(key []byte) (cipher.Block, error) {
	switch len(key) {
	case 16, 24, 32:
		return aes.NewCipher(key)
	}
	return nil, keySizeError(len(key))
}

// broken wraps AES and misbehaves in one way.
type broken struct {
	cipher.Block
	mode  string
	calls *int
}

func brokenBlock(mode string) broken {
	b, _ := aes.NewCipher(make([]byte, 16))
	return broken{b, mode, new(int)}
}

func (b broken) Encrypt(dst, src []byte) {
	switch b.mode {
	case "lenient":
		return
	case "inplace":
		if &dst[0] == &src[0] {
			dst[0] ^= 1
			return
		}
	case "random":
		b.Block.Encrypt(dst, src)
		*b.calls++
		if *b.calls == 2 {
			dst[0] ^= 1
		}
		return
	}
	b.Block.Encrypt(dst, src)
}

func (b broken) Decrypt(dst, src []byte) {
	switch b.mode {
	case "lenient":
		return
	case "decrypt":
		b.Block.Decrypt(dst, src)
		dst[0] ^= 1
		return
	case "inplace-decrypt":
		if &dst[0] == &src[0] {
			dst[0] ^= 1
			return
		}
	}
	b.Block.Decrypt(dst, src)
}

// batch adds batch methods to broken. Its mode names the call that goes wrong.
type batch struct{ broken }

func (b batch) EncryptBlocks(dst, src []byte) { b.run("enc", dst, src, b.Encrypt) }
func (b batch) DecryptBlocks(dst, src []byte) { b.run("dec", dst, src, b.Decrypt) }

func (b batch) run(dir string, dst, src []byte, f func(dst, src []byte)) {
	if b.mode == "lenient" {
		return
	}
	if len(src)%16 != 0 || len(dst) < len(src) {
		panic("bad length")
	}
	inPlace := len(src) > 0 && &dst[0] == &src[0]
	for o := 0; o < len(src); o += 16 {
		f(dst[o:o+16], src[o:o+16])
	}
	// "batch-enc" and "batch-dec" go wrong out of place only, so that each
	// comparison of CheckBlocks has a fault no other one sees.
	if len(src) > 0 && (!inPlace && b.mode == "batch-"+dir || inPlace && b.mode == "batch-inplace-"+dir) {
		dst[0] ^= 1
	}
}

func write(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "v.vec")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// vec returns a two-block AES vector in Botan's form, with the named field
// replaced.
func vec(t *testing.T, field, value string) string {
	t.Helper()
	key := make([]byte, 16)
	in := []byte("0123456789abcdefFEDCBA9876543210")
	out := make([]byte, len(in))
	c, _ := aes.NewCipher(key)
	c.Encrypt(out, in)
	c.Encrypt(out[16:], in[16:])
	m := map[string]string{"Key": fmt.Sprintf("%x", key), "In": fmt.Sprintf("%x", in), "Out": fmt.Sprintf("%x", out)}
	if field != "" {
		m[field] = value
	}
	return write(t, fmt.Sprintf("# comment = ignored\n[Section]\nKey = %s\nIn = %s\nOut = %s\n", m["Key"], m["In"], m["Out"]))
}

func TestVectors(t *testing.T) {
	if n := CheckVectors(t, newAES, vec(t, "", ""), 1); n != 1 {
		t.Fatalf("%d vectors", n)
	}
	vs := ReadVectors(t, write(t, "PT=00\nKEY=01\nCT=02\nKEY=03\nCT=04\n"))
	if got := fmt.Sprintf("%v", vs); got != "[{[1] [0] [2]} {[3] [0] [4]}]" {
		t.Fatalf("vectors = %s", got)
	}
}

func TestVectorsRefuses(t *testing.T) {
	check := func(path string, min int, f NewCipher) func(testing.TB) {
		return func(tb testing.TB) { CheckVectors(tb, f, path, min) }
	}
	other, _ := aes.NewCipher([]byte("0123456789abcdef"))
	fails(t, "bad hexadecimal", func(tb testing.TB) { Unhex(tb, "zz") })
	fails(t, "no such file", func(tb testing.TB) { ReadVectors(tb, filepath.Join(t.TempDir(), "absent")) })
	fails(t, "token too long", func(tb testing.TB) { ReadVectors(tb, write(t, strings.Repeat("a", 2<<20))) })
	fails(t, "want at least 2", check(vec(t, "", ""), 2, newAES))
	fails(t, "invalid key size", check(vec(t, "Key", "00"), 1, newAES))
	fails(t, "bad vector lengths 0/0", check(write(t, "Key = 00000000000000000000000000000000\nOut =\n"), 1, newAES))
	fails(t, "bad vector lengths 1/32", check(vec(t, "In", "00"), 1, newAES))
	fails(t, "bad vector lengths 32/16", check(vec(t, "Out", strings.Repeat("00", 16)), 1, newAES))
	fails(t, "encrypt =", check(vec(t, "", ""), 1, func([]byte) (cipher.Block, error) { return other, nil }))
	fails(t, "decrypt =", check(vec(t, "", ""), 1, func(k []byte) (cipher.Block, error) {
		c, err := aes.NewCipher(k)
		return broken{c, "decrypt", new(int)}, err
	}))
}

func TestKeySizes(t *testing.T) {
	KeySizes[keySizeError](t, newAES, 40, 16, 24, 32)
	fails(t, "key 16", func(tb testing.TB) { KeySizes[keySizeError](tb, newAES, 40) })
	fails(t, "key 8", func(tb testing.TB) { KeySizes[keySizeError](tb, newAES, 40, 8) })
	ret := func(c cipher.Block, err error) NewCipher {
		return func([]byte) (cipher.Block, error) { return c, err }
	}
	small := struct{ cipher.Block }{smallBlock{}}
	fails(t, "key 0", func(tb testing.TB) { KeySizes[keySizeError](tb, ret(small, nil), 0, 0) })
	fails(t, "key 0", func(tb testing.TB) { KeySizes[keySizeError](tb, ret(brokenBlock(""), errors.New("x")), 0, 0) })
	fails(t, "key 0", func(tb testing.TB) { KeySizes[keySizeError](tb, ret(brokenBlock(""), keySizeError(0)), 0) })
	fails(t, "key 0", func(tb testing.TB) { KeySizes[keySizeError](tb, ret(nil, errors.New("x")), 0) })
	fails(t, "key 0", func(tb testing.TB) { KeySizes[keySizeError](tb, ret(nil, keySizeError(1)), 0) })
	fails(t, "does not say", func(tb testing.TB) { KeySizes[vagueError](tb, ret(nil, vagueError(0)), 0) })
}

type smallBlock struct{ cipher.Block }

func (smallBlock) BlockSize() int { return 8 }

func TestProperties(t *testing.T) {
	c := brokenBlock("")
	Panics(t, c)
	InPlace(t, c)
	RoundTrip(t, c, make([]byte, 20))
	for _, name := range []string{"enc short src", "enc short dst", "dec short src", "dec short dst"} {
		fails(t, name+": no panic", func(tb testing.TB) { Panics(tb, brokenBlock("lenient")) })
	}
	fails(t, "in-place encrypt", func(tb testing.TB) { InPlace(tb, brokenBlock("inplace")) })
	fails(t, "in-place decrypt", func(tb testing.TB) { InPlace(tb, brokenBlock("inplace-decrypt")) })
	fails(t, "round trip failed", func(tb testing.TB) { RoundTrip(tb, brokenBlock("decrypt"), make([]byte, 16)) })
	fails(t, "not deterministic", func(tb testing.TB) { RoundTrip(tb, brokenBlock("random"), make([]byte, 16)) })
}

func TestBlocks(t *testing.T) {
	good := func(k []byte) (cipher.Block, error) {
		c, err := aes.NewCipher(k)
		return batch{broken{c, "", new(int)}}, err
	}
	Blocks(t, good, 5, 16, 32)
	BlocksPanics(t, batch{brokenBlock("")})
	for _, name := range []string{"enc partial block", "enc short dst", "dec partial block", "dec short dst"} {
		fails(t, name+": no panic", func(tb testing.TB) { BlocksPanics(tb, batch{brokenBlock("lenient")}) })
	}
	fails(t, "no EncryptBlocks", func(tb testing.TB) { AsBlocks(tb, brokenBlock("")) })
	fails(t, "key 1", func(tb testing.TB) { Blocks(tb, newAES, 1, 1) })
	for mode, want := range map[string]string{
		"batch-enc":         "EncryptBlocks differs on",
		"batch-dec":         "DecryptBlocks differs on",
		"batch-inplace-enc": "in-place EncryptBlocks",
		"batch-inplace-dec": "in-place DecryptBlocks",
	} {
		fails(t, want, func(tb testing.TB) { CheckBlocks(tb, batch{brokenBlock(mode)}, make([]byte, 32)) })
	}
}

// counter counts the calls a benchmark makes.
type counter struct {
	batch
	enc, dec *int
}

func (c counter) Encrypt([]byte, []byte)       { *c.enc++ }
func (c counter) Decrypt([]byte, []byte)       { *c.dec++ }
func (c counter) EncryptBlocks([]byte, []byte) { *c.enc++ }
func (c counter) DecryptBlocks([]byte, []byte) { *c.dec++ }

func TestBenchmarks(t *testing.T) {
	for name, f := range map[string]func(*testing.B, counter, bool){
		"block":  func(b *testing.B, c counter, dec bool) { BenchBlock(b, c, 64, dec) },
		"blocks": func(b *testing.B, c counter, dec bool) { BenchBlocks(b, c, 64, dec) },
	} {
		for _, dec := range []bool{false, true} {
			c := counter{enc: new(int), dec: new(int)}
			r := testing.Benchmark(func(b *testing.B) { f(b, c, dec) })
			used, idle := *c.enc, *c.dec
			if dec {
				used, idle = idle, used
			}
			if r.Bytes != 64 || used == 0 || idle != 0 {
				t.Errorf("%s dec=%v: bytes %d, %d calls, %d the other way", name, dec, r.Bytes, used, idle)
			}
		}
	}
}
