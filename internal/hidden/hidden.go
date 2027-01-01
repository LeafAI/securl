// Package hidden asks for a secret on the terminal. What is typed is hidden before the question appears: a person who types fast, or
// pastes, would otherwise see the first of it on the screen.
package hidden

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"

	"golang.org/x/term"
)

var (
	mu     sync.Mutex
	before *term.State // how the terminal was before Ask hid what is typed
)

// Ask hides what is typed on standard input, if that is a terminal, and then writes the question. Read or ReadContext must follow.
func Ask(w io.Writer, question string) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		if s, err := term.GetState(fd); err == nil && echoOff(fd) == nil {
			mu.Lock()
			before = s
			mu.Unlock()
		}
	}
	fmt.Fprint(w, question)
}

// Read reads a line from the terminal without showing it, and then shows what is typed again.
func Read() (string, error) { return ReadContext(context.Background()) }

// ReadContext is Read that ends with ctx.
func ReadContext(ctx context.Context) (string, error) {
	fd := int(os.Stdin.Fd())
	mu.Lock()
	was := before
	before = nil
	mu.Unlock()
	if was == nil {
		s, err := term.GetState(fd)
		if err != nil {
			return "", err
		}
		was = s
	}
	defer term.Restore(fd, was)
	type line struct {
		text []byte
		err  error
	}
	got := make(chan line, 1)
	go func() { b, err := term.ReadPassword(fd); got <- line{b, err} }()
	select {
	case l := <-got:
		return string(l.text), l.err
	case <-ctx.Done(): // the read goes on, and the terminal is given back all the same
		return "", ctx.Err()
	}
}
