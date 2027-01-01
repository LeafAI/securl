//go:build linux || darwin

package hidden

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func echoes() bool {
	t, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), getTermios)
	return err != nil || t.Lflag&unix.ECHO != 0
}

// watching notes, at the moment the question is written, whether the terminal would show what is typed.
type watching struct{ echo *bool }

func (w watching) Write(p []byte) (int, error) { *w.echo = echoes(); return os.Stdout.Write(p) }

func TestMain(m *testing.M) {
	if os.Getenv("HIDDEN_TEST_CHILD") == "" {
		os.Exit(m.Run())
	}
	start, atQuestion := echoes(), true
	Ask(watching{&atQuestion}, "Question: ")
	s, err := Read()
	fmt.Printf("\nstart=%v question=%v after=%v length=%d err=%v\n", start, atQuestion, echoes(), len(s), err)
}

func TestTheTerminalHidesBeforeTheQuestionIsThere(t *testing.T) {
	expect, err := exec.LookPath("expect")
	if err != nil {
		t.Skip("expect is not installed")
	}
	cmd := exec.Command(expect, "-c", `set timeout 20; spawn -noecho $env(CHILD); expect "Question: "; send "typed fast\r"; expect eof`)
	cmd.Env = append(os.Environ(), "HIDDEN_TEST_CHILD=1", "CHILD="+os.Args[0])
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "start=true question=false after=true length=10 err=<nil>") || bytes.Contains(out, []byte("typed fast")) {
		t.Errorf("%s", out)
	}
}

func TestWithoutATerminalTheQuestionIsJustWritten(t *testing.T) {
	var b bytes.Buffer
	Ask(&b, "Question: ")
	if b.String() != "Question: " {
		t.Errorf("%q", b.String())
	}
}
