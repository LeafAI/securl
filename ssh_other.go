//go:build !unix

package main

import (
	"context"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/mcpserver"
)

func sshSocketPath(*config.Config) string { return "" }

func serveSSH(context.Context, *config.Config, *mcpserver.Server, func(string, ...any)) func() {
	return func() {}
}
