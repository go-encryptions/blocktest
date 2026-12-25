// Package botanbench makes `botan speed` readable as Go benchmarks, so abbench
// can interleave Botan with a module's own benchmarks and benchstat can compare
// them.
//
// Each benchmark reports ns/op for one buffer, taken from a single run of
// `botan speed` (a Botan figure is a rate over its own --msec window, not a
// per-iteration time). It is meant to be imported from _test.go files only;
// importing it registers the flags -botan.msec and -botan.clear-cpuid.
package botanbench

import (
	"flag"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"sync"
	"testing"
)

var (
	clearCPUID = flag.String("botan.clear-cpuid", "", "value of botan speed --clear-cpuid (to measure Botan's scalar code)")
	msec       = flag.Int("botan.msec", 500, "botan speed --msec")
)

// command is replaced by the tests.
var command = exec.Command

// Speed is one algorithm at one buffer size.
type Speed struct {
	algo string
	size int

	once sync.Once
	nsOp map[string]float64
	err  error
}

// New describes `botan speed --buf-size=size algo`. Nothing is run until the
// first benchmark.
func New(algo string, size int) *Speed { return &Speed{algo: algo, size: size} }

func (s *Speed) measure() {
	args := []string{"speed", "--buf-size=" + strconv.Itoa(s.size), "--msec=" + strconv.Itoa(*msec)}
	if *clearCPUID != "" {
		args = append(args, "--clear-cpuid="+*clearCPUID)
	}
	out, err := command("botan", append(args, s.algo)...).Output()
	if err != nil {
		s.err = fmt.Errorf("botan speed %s: %w", s.algo, err)
		return
	}
	rate := regexp.MustCompile(regexp.QuoteMeta(s.algo) + `(?: \[[^\]]*\])? (encrypt|decrypt) buffer size ` +
		strconv.Itoa(s.size) + ` bytes: ([0-9.]+) MiB/sec`)
	s.nsOp = map[string]float64{}
	for _, m := range rate.FindAllStringSubmatch(string(out), -1) {
		mib, err := strconv.ParseFloat(m[2], 64)
		if err != nil || mib <= 0 {
			continue
		}
		s.nsOp[m[1]] = float64(s.size) / (mib * 1048576) * 1e9
	}
	if len(s.nsOp) != 2 {
		s.err = fmt.Errorf("unexpected botan output: %q", out)
	}
}

func (s *Speed) report(b *testing.B, dir string) {
	s.once.Do(s.measure)
	if s.err != nil {
		b.Fatal(s.err)
	}
	for i := 0; i < b.N; i++ {
	}
	b.ReportMetric(s.nsOp[dir], "ns/op")
}

// Encrypt reports Botan's encryption time for one buffer.
func (s *Speed) Encrypt(b *testing.B) { s.report(b, "encrypt") }

// Decrypt reports Botan's decryption time for one buffer.
func (s *Speed) Decrypt(b *testing.B) { s.report(b, "decrypt") }
