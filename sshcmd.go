package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/sshcli"
	"github.com/LeafAI/securl/internal/vault"
)

// withoutConfig takes --config and its value out of the arguments of a command that runs in its own process.
func withoutConfig(args []string) (rest []string, path string) {
	path = config.DefaultPath()
	for i := 0; i < len(args); i++ {
		if (args[i] == "-config" || args[i] == "--config") && i+1 < len(args) {
			path = args[i+1]
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	return rest, path
}

// runSSH runs `securl ssh ...`, except `key-list`, which is the tool of that name and goes where every tool does.
func runSSH(args []string) int {
	rest, path := withoutConfig(args)
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "securl ssh: "+err.Error())
		return 1
	}
	if len(rest) == 1 && rest[0] == "env" {
		sock := sshSocketPath(cfg)
		if sock == "" {
			fmt.Fprintln(os.Stderr, "securl ssh: there is no SSH agent on this system")
			return 1
		}
		fmt.Printf("export SSH_AUTH_SOCK='%s'\n", strings.ReplaceAll(sock, "'", `'\''`))
		return 0
	}
	return sshcli.Run(rest, sshcli.Env{Config: cfg, Vault: vault.New(cfg.Vault.Dir), Out: os.Stdout, Err: os.Stderr, ReadSecret: terminalSecret()})
}
