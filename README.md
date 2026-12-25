# blocktest

Test harness shared by the go-encryptions block cipher modules (`camellia`,
`kuznyechik`, `serpent`, `twofish`). Import it from `_test.go` files only.

- `blocktest`: known-answer vector files (Botan's and the designers' KAT
  forms), the properties of a 128-bit `cipher.Block` (key sizes, panics,
  in-place use, round trip, batch methods) and throughput benchmarks.
- `blocktest/botanbench`: `botan speed` reported as Go benchmarks, to set a
  module's figures against Botan's.

```go
func TestBotanVectors(t *testing.T) {
	blocktest.CheckVectors(t, NewCipher, "testdata/botan.vec", 17)
}

func TestKeySize(t *testing.T) { blocktest.KeySizes[KeySizeError](t, NewCipher, 40, 16, 24, 32) }
```

No dependencies outside the standard library. BSD 3-Clause.
