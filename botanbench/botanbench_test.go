package botanbench

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestMain doubles as the fake botan: with BOTAN_FAKE set it prints it (or
// fails) after checking the arguments, and runs no test.
func TestMain(m *testing.M) {
	if out, ok := os.LookupEnv("BOTAN_FAKE"); ok {
		if out == "fail" {
			os.Exit(1)
		}
		fmt.Printf("%s\nargs: %s\n", out, strings.Join(os.Args[1:], " "))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fake(t *testing.T, out string) *[]string {
	t.Helper()
	var got []string
	command = func(name string, args ...string) *exec.Cmd {
		got = append([]string{name}, args...)
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "BOTAN_FAKE="+out)
		return c
	}
	t.Cleanup(func() { command = exec.Command })
	return &got
}

const good = `A-1.x encrypt buffer size 1024 bytes: 1.0 MiB/sec
A-1.x [simd] decrypt buffer size 1024 bytes: 2.0 MiB/sec`

func TestMeasure(t *testing.T) {
	got := fake(t, good)
	s := New("A-1.x", 1024)
	s.measure()
	if s.err != nil {
		t.Fatal(s.err)
	}
	want := 1024.0 / 1048576 * 1e9
	if math.Abs(s.nsOp["encrypt"]-want) > 1e-6 || math.Abs(s.nsOp["decrypt"]-want/2) > 1e-6 {
		t.Fatalf("ns/op = %v", s.nsOp)
	}
	if a := strings.Join(*got, " "); a != "botan speed --buf-size=1024 --msec=500 A-1.x" {
		t.Fatalf("command = %q", a)
	}

	*clearCPUID = "neon"
	defer func() { *clearCPUID = "" }()
	New("A-1.x", 1024).measure()
	if a := strings.Join(*got, " "); a != "botan speed --buf-size=1024 --msec=500 --clear-cpuid=neon A-1.x" {
		t.Fatalf("command = %q", a)
	}
}

func TestMeasureRefuses(t *testing.T) {
	for name, out := range map[string]string{
		"command fails":  "fail",
		"one direction":  "A-1.x encrypt buffer size 1024 bytes: 1.0 MiB/sec",
		"zero rate":      strings.Replace(good, "1.0 MiB", "0 MiB", 1),
		"not a number":   strings.Replace(good, "1.0 MiB", "1.0. MiB", 1),
		"other size":     strings.ReplaceAll(good, "1024", "4096"),
		"dot is literal": strings.ReplaceAll(good, "A-1.x", "A-1yx"),
	} {
		fake(t, out)
		s := New("A-1.x", 1024)
		s.measure()
		if s.err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// A botan that fails to run is reported as such, not as unreadable output.
func TestMeasureCommandError(t *testing.T) {
	fake(t, "fail")
	s := New("A-1.x", 1024)
	s.measure()
	var exit *exec.ExitError
	if !errors.As(s.err, &exit) {
		t.Fatalf("error = %v", s.err)
	}
}

func TestBenchmarks(t *testing.T) {
	fake(t, good)
	s := New("A-1.x", 1024)
	for name, f := range map[string]func(*testing.B){"encrypt": s.Encrypt, "decrypt": s.Decrypt} {
		r := testing.Benchmark(f)
		if got := r.Extra["ns/op"]; got != s.nsOp[name] || got == 0 {
			t.Errorf("%s: ns/op = %v, want %v", name, got, s.nsOp[name])
		}
	}
	fake(t, "fail")
	if r := testing.Benchmark(New("A-1.x", 1024).Encrypt); r.N != 0 {
		t.Errorf("benchmark passed without botan: %v", r)
	}
}
