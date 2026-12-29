package climode

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Unlock is `securl unlock`: it asks the person to open the vault of the running daemon, and waits.
//
// It is the one thing a command can do for a locked daemon, and it is done the way an agent does it: the daemon sends the
// link (to DingTalk, or back here with security.link_via_agent) and the person types the passphrase on the page. When no tunnel
// works, or with --terminal, the person types it here instead. It then goes to the daemon in an exchange of its own beside MCP
// (see daemon.Unlock): no tool takes a passphrase, so that nothing an agent can call could be made to carry one.
//
// Without a daemon there is nothing for it to do: a vault opened in this process would be locked again when the command
// ends. That is an error, and says how to start one, not a quiet fallback.
func Unlock(ctx context.Context, env Env) int {
	if env.NoDaemon {
		fmt.Fprintln(env.Err, "securl unlock: --no-daemon makes no sense here: unlock opens the vault of a running daemon, and without one there is nothing that would stay open")
		return exitUsage
	}
	b, err := dialDaemon(ctx, env)
	if err != nil {
		if isNotRunning(err) {
			fmt.Fprintf(env.Err, "securl unlock: no daemon is running, so there is no vault to open that would stay open (start one with `securl daemon`)\n")
		} else {
			fmt.Fprintf(env.Err, "securl unlock: the daemon did not answer: %v\n", err)
		}
		return exitSetup
	}
	defer b.close()
	if env.TypeHere {
		return unlockHere(ctx, env, b.cs)
	}
	return unlockThroughServer(ctx, env, b.cs, true)
}

// unlockHere is `securl unlock --terminal`: for a person whose link does not work, or who has no use for one.
func unlockHere(ctx context.Context, env Env, cs *mcp.ClientSession) int {
	if env.Secret == nil {
		fmt.Fprintln(env.Err, "securl unlock: --terminal needs a terminal: the passphrase is never read from a pipe")
		return exitUsage
	}
	if vaultIsShut(ctx, cs) {
		if code := typePassphrase(env, func(pass string) (bool, error) { return unlockTyped(ctx, env, pass) }); code != 0 {
			return code
		}
	}
	return finish(env, map[string]any{"status": "unlocked"}, false)
}
