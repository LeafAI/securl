package climode

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Unlock is `securl unlock`: it opens the vault of the running daemon.
//
// On a terminal the person types the passphrase here. It goes to the daemon in an exchange of its own beside MCP (see
// daemon.Unlock): no tool takes a passphrase, so that nothing an agent can call could be made to carry one. Without a terminal it does
// what an agent does: the daemon sends the person a link and this waits. A daemon that has not been opened since it started sends none,
// so the first time it takes a terminal.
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
	if env.TypeHere || env.Secret != nil {
		return unlockHere(ctx, env, b.cs)
	}
	return unlockThroughServer(ctx, env, b.cs, true)
}

// unlockHere asks for the passphrase on this terminal. --terminal makes the lack of one an error instead of a link.
func unlockHere(ctx context.Context, env Env, cs *mcp.ClientSession) int {
	if env.Secret == nil {
		fmt.Fprintln(env.Err, "securl unlock: --terminal needs a terminal: the passphrase is never read from a pipe")
		return exitUsage
	}
	if out, _, _ := callTool(ctx, cs, "vault_status", map[string]any{}); out["state"] == "not_initialized" {
		fmt.Fprintln(env.Err, "securl: the vault has not been set up yet: run `securl vault init`")
		return exitSetup
	}
	if shut, _ := vaultIsShut(ctx, cs); shut {
		if code := typePassphrase(env, func(pass string) (bool, error) { return unlockTyped(ctx, env, pass) }); code != 0 {
			return code
		}
	}
	return finish(env, map[string]any{"status": "unlocked"}, false)
}
