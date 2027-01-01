// Command securl is an MCP server that sends authenticated HTTP requests to internal websites on behalf of an AI agent.
// A person types the credential once, through a protected link; the credentials stay in an encrypted vault, are
// put into each request here, and are removed from the answer, so the agent never holds a cookie, a token or a password.
//
// Usage:
//
//	securl [-config file]        MCP over stdio, passed on to the running daemon (no arguments: this is what an MCP client starts)
//	securl serve [-config file]  the same, by name
//	securl [serve] -daemon      serve MCP over stdio and be the daemon too, in this one process (a container)
//	securl unlock                open the vault of the running daemon with the passphrase typed on this terminal
//	securl daemon [-config file] the long-running process the commands below talk to (securl daemon status: is it running)
//	securl <group> <command> ... run one tool from the command line (securl session open --url ...; see securl help)
//	securl version               print the version
//	securl page [dir]            write the static login page (to open locally instead of GitHub Pages)
//	securl doctor [-tunnel] [-send]  check the setup, try the tunnel providers, send a test message
//	securl config <command>      guided, validated editing of the config file (init, site add, set, show, ...)
//	securl setup                 set this machine up: Zulip, the vault, the daemon and your phone
//	securl device <command>      register the approver app on a phone or computer (add), list and remove devices
//	securl vault <command>       make the vault that holds every secret (init), look at it (status), change its passphrase (passwd)
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/mcpserver"
	"github.com/LeafAI/securl/internal/tunnel"
	"github.com/LeafAI/securl/internal/web"

	_ "github.com/LeafAI/securl/internal/site/archery"
	_ "github.com/LeafAI/securl/internal/site/gitlab"
	_ "github.com/LeafAI/securl/internal/site/jenkins"
	_ "github.com/LeafAI/securl/internal/site/kibana"
	_ "github.com/LeafAI/securl/internal/site/kubesphere"
	_ "github.com/LeafAI/securl/internal/site/nightingale"
	_ "github.com/LeafAI/securl/internal/site/noauth"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "page" {
		dir := "securl-page"
		if len(os.Args) > 2 {
			dir = os.Args[2]
		}
		if err := web.WriteTo(dir); err != nil {
			log.Fatal(err)
		}
		abs, _ := filepath.Abs(dir)
		fmt.Println("SHA-256 of the page files (the hosted page publishes the same SHA256SUMS):")
		for _, line := range web.Checksums() {
			fmt.Println("  " + line)
		}
		fmt.Printf("wrote the login page to %s\nOpen %s/index.html in a browser, then paste the link from DingTalk or Zulip\n"+
			"(or set web.page_url to file://%s/index.html so links point at this copy).\n", abs, abs, abs)
		return
	}

	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(versionLine())
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "config" {
		os.Exit(runConfig(os.Args[2:]))
	}

	if len(os.Args) > 1 && os.Args[1] == "setup" {
		os.Exit(runSetup(os.Args[2:]))
	}

	if len(os.Args) > 1 && os.Args[1] == "device" {
		os.Exit(runDevice(os.Args[2:]))
	}

	if len(os.Args) > 1 && os.Args[1] == "vault" {
		os.Exit(runVault(os.Args[2:]))
	}

	if len(os.Args) > 1 && os.Args[1] == "ssh" && !(len(os.Args) > 2 && os.Args[2] == "key-list") {
		os.Exit(runSSH(os.Args[2:]))
	}

	if len(os.Args) > 2 && os.Args[1] == "zulip" && os.Args[2] == "follow" {
		os.Exit(runZulipFollow(os.Args[3:]))
	}

	if len(os.Args) > 2 && os.Args[1] == "approvals" && os.Args[2] == "policy" {
		os.Exit(runApprovalsPolicy(os.Args[3:]))
	}

	if len(os.Args) == 4 && os.Args[1] == tunnel.ConnectCommand { // run by ssh, for tunnel.proxy
		if err := tunnel.Connect(os.Args[2], os.Args[3], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "securl: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "unlock" {
		os.Exit(runUnlock(os.Args[2:]))
	}

	if len(os.Args) > 1 && os.Args[1] == "daemon" {
		os.Exit(runDaemon(os.Args[2:]))
	}

	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		os.Exit(runDoctor(os.Args[2:]))
	}

	// With no arguments, or with only flags (securl -config file), this is the MCP server on stdio, exactly as before. A
	// word is a command: `securl serve` is the same server by name, and every tool is a command of its own.
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		if os.Args[1] == "serve" {
			os.Args = append(os.Args[:1], os.Args[2:]...)
		} else {
			os.Exit(runTool(os.Args[1:]))
		}
	}

	cfgPath := flag.String("config", config.DefaultPath(), "config file")
	withDaemon := flag.Bool("daemon", false, "be the daemon too: serve this MCP client and the daemon's socket from this one process, instead of passing the client on to a running daemon")
	flag.Parse()
	log.SetOutput(os.Stderr) // stdout is the MCP transport

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	// A stop is handled from before the socket exists, for the reason the daemon does it: the socket appearing says "up", and a stop
	// that comes straight after must not kill the process and leave the file behind.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !*withDaemon {
		if relayed, err := relayStdio(ctx, cfg); err != nil {
			log.Fatalf("securl: %v", err)
		} else if relayed {
			return
		}
	}
	// The socket is made before anything is served: a daemon that is already there is a reason not to start, said at once, and not
	// a server that answers on stdio while the commands of the command line go to somebody else.
	sock, err := openSocket(cfg, *withDaemon)
	if err != nil {
		log.Fatalf("%v", err)
	}
	srv, app, err := mcpserver.New(cfg, mcpserver.Options{TypedFirst: *withDaemon})
	if err != nil {
		sock.close()
		log.Fatalf("setup: %v", err)
	}
	sock.serve(ctx, srv, app)
	err = srv.Run(ctx, &mcp.StdioTransport{})
	stop() // stdio is over: the socket is stopped too, and the process leaves
	finishServing(sock, app)
	if err != nil && ctx.Err() == nil {
		log.Fatalf("server: %v", err)
	}
}

// finishServing ends what runs beside stdio and lets go of what the process holds. It waits for the socket to stop, so that the socket
// file is gone before the process is; when the socket was served, the vault is locked first, as the daemon does, so that the
// passphrase is not kept past the process. (Stdio alone has never done it: the process ends and its memory goes with it.)
func finishServing(sock *socketServer, app *mcpserver.Server) {
	sock.wait()
	if sock.active() {
		app.Lock()
	}
	app.Close() // tear down tunnels of pending logins
}
