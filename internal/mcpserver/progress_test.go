package mcpserver

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

func TestARepeatedProgressMessageIsLoggedOnce(t *testing.T) {
	var lines []string
	s := &Server{log: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }}
	var p progress
	for _, msg := range []string{"waiting", "waiting", "working", "working", "waiting"} {
		s.progress(context.Background(), nil, &p, msg)
	}
	if want := []string{"waiting", "working", "waiting"}; !slices.Equal(lines, want) {
		t.Errorf("logged %q, want %q", lines, want)
	}
}
