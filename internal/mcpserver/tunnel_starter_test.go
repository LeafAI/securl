package mcpserver

import (
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/tunnel"
)

func TestAProviderThatFailedIsTriedAfterTheOthersForAWhile(t *testing.T) {
	now := time.Now()
	s := &tunnelStarter{providers: []*tunnel.Provider{{Name: "a"}, {Name: "b"}, {Name: "c"}}, failed: map[string]time.Time{}}
	is := func(want string) {
		t.Helper()
		got := ""
		for _, p := range s.order(now) {
			got += p.Name
		}
		if got != want {
			t.Errorf("order %s, want %s", got, want)
		}
	}
	is("abc")
	s.failed["a"] = now.Add(-time.Minute)
	is("bca")
	s.failed["b"] = now
	is("cab")
	s.failed["a"], s.failed["b"] = now.Add(-failedFor), now.Add(-failedFor)
	is("abc")
}
