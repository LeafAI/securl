package mcpserver

import (
	"context"
	"strings"
	"testing"
)

func TestAWaitThatIsGivenUpIsNotAFailureAndSaysHowToGoOn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := stopped(ctx, toolSessionWait+" with login_id lg_1")
	if e.Code != "cancelled" || !e.Retryable || !strings.Contains(e.Hint, "session_wait with login_id lg_1") {
		t.Fatalf("%+v", e)
	}
}
