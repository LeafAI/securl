package daemonlog

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newLog(t *testing.T) (*Log, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "x.log")
	l, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, path
}

func TestEveryLineHasTheTime(t *testing.T) {
	l, path := newLog(t)
	fmt.Fprintf(l, "securl daemon: %s\n", "one")
	b, _ := os.ReadFile(path)
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}(Z|[+-]\d\d:\d\d) securl daemon: one\n$`).Match(b) {
		t.Errorf("%q", b)
	}
}

func TestAFullLogIsSetAsideAndTheOldestIsDropped(t *testing.T) {
	l, path := newLog(t)
	l.max = 10
	for n := 1; n <= 5; n++ {
		fmt.Fprintf(l, "line %d\n", n)
	}
	for file, want := range map[string]string{path: "line 5", path + ".1": "line 4", path + ".2": "line 3"} {
		if b, _ := os.ReadFile(file); !strings.Contains(string(b), want) || strings.Count(string(b), "\n") != 1 {
			t.Errorf("%s: %q", file, b)
		}
		if st, err := os.Stat(file); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", file, st, err)
		}
	}
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Error("a third old file is kept")
	}
}

func TestLinesAreCopiedToTheSystemLogWithoutASecondTime(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is not installed")
	}
	l, _ := newLog(t)
	out := filepath.Join(t.TempDir(), "system")
	l.Copy(func() *exec.Cmd { return exec.Command("sh", "-c", `cat >> "$0"`, out) })
	fmt.Fprintln(l, "one")
	fmt.Fprintln(l, "two")
	l.Close()
	if b, _ := os.ReadFile(out); string(b) != "one\ntwo\n" {
		t.Errorf("%q", b)
	}
}

func TestASystemLogThatFailsOrHangsHoldsNothingUp(t *testing.T) {
	for name, command := range map[string]func() *exec.Cmd{
		"missing": func() *exec.Cmd { return exec.Command("/nonexistent/logger") },
		"hangs":   func() *exec.Cmd { return exec.Command("sleep", "4") },
	} {
		l, path := newLog(t)
		l.Copy(command)
		began := time.Now()
		for range 2000 {
			fmt.Fprintln(l, strings.Repeat("x", 200))
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("%s: writing took %v", name, took)
		}
		l.Close()
		if b, _ := os.ReadFile(path); strings.Count(string(b), "\n") != 2000 {
			t.Errorf("%s: the file lost lines", name)
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("%s: closing took %v", name, took)
		}
	}
}
