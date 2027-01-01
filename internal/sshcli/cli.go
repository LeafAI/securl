// Package sshcli is `securl ssh ...`: making, importing, exporting and removing SSH keys.
//
// These commands change or reveal private keys, so each runs in a process of its own, needs a terminal, and asks there for
// the passphrase of the vault. None of them is a tool, and none goes to the daemon.
package sshcli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/hidden"
	"github.com/LeafAI/securl/internal/sshkeys"
	"github.com/LeafAI/securl/internal/vault"
)

// Env is what a command works with.
type Env struct {
	Config *config.Config
	Vault  *vault.Vault
	Out    io.Writer
	Err    io.Writer
	// ReadSecret reads a line without echo from the terminal; nil when there is no terminal.
	ReadSecret func() (string, error)
}

const Usage = `usage: securl ssh <command>

  generate <name> [--type ed25519|mldsa44-ed25519] [--comment TEXT]
  import <name> <private-key-file> [--comment TEXT]
  export <name> <output-file> [--unencrypted]
  policy <name> ask|always-ask|allow
  delete <name>
  list
  public <name>
  env                      the line that points SSH_AUTH_SOCK at securl's agent
  key-list                 the same list, from the running daemon

mldsa44-ed25519 is a post-quantum key; the server and the client both need OpenSSH 10.6 or later.
The commands above "env" ask for the passphrase of the vault and need a terminal.`

// maxKeyFile bounds what is read as a private key.
const maxKeyFile = 64 << 10

var errUsage = errors.New("usage")

// Run runs one command and returns the exit code: 0 done, 1 failed, 2 wrong usage.
func Run(args []string, env Env) int {
	err := run(args, &env)
	switch {
	case errors.Is(err, errUsage):
		fmt.Fprintln(env.Err, Usage)
		return 2
	case err != nil:
		fmt.Fprintf(env.Err, "securl ssh: %v\n", err)
		return 1
	}
	return 0
}

// options splits the flags from the words, which may be given in any order.
func options(args []string, set func(*flag.FlagSet)) ([]string, error) {
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set(fs)
	var words []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, errUsage
		}
		if fs.NArg() == 0 {
			return words, nil
		}
		words, args = append(words, fs.Arg(0)), fs.Args()[1:]
	}
}

func run(args []string, env *Env) error {
	if len(args) == 0 {
		return errUsage
	}
	command := args[0]
	var keyType, comment string
	var unencrypted bool
	words, err := options(args[1:], func(fs *flag.FlagSet) {
		switch command {
		case "generate":
			fs.StringVar(&keyType, "type", "ed25519", "")
			fs.StringVar(&comment, "comment", "", "")
		case "import":
			fs.StringVar(&comment, "comment", "", "")
		case "export":
			fs.BoolVar(&unencrypted, "unencrypted", false, "")
		}
	})
	if err != nil {
		return err
	}
	want := map[string]int{"generate": 1, "import": 2, "export": 2, "policy": 2, "delete": 1, "list": 0, "public": 1}
	n, known := want[command]
	if !known || len(words) != n {
		return errUsage
	}
	if command == "policy" {
		if _, err := sshkeys.ParsePolicy(words[1]); err != nil {
			return err
		}
	}
	if err := env.open(); err != nil {
		return err
	}
	defer env.Vault.Lock()
	switch command {
	case "generate":
		k, err := sshkeys.Generate(env.Vault, words[0], keyType, comment)
		if err != nil {
			return err
		}
		env.record("ssh_key_generated", k)
		env.show(k)
		return nil
	case "import":
		return env.importKey(words[0], words[1], comment)
	case "export":
		return env.export(words[0], words[1], unencrypted)
	case "policy":
		if err := sshkeys.SetPolicy(env.Vault, words[0], sshkeys.Policy(words[1])); err != nil {
			return err
		}
		k, err := sshkeys.Get(env.Vault, words[0])
		if err != nil {
			return err
		}
		env.record("ssh_key_policy", k)
		fmt.Fprintf(env.Out, "%s: %s\n", k.Name, k.Policy)
		return nil
	case "delete":
		k, err := sshkeys.Get(env.Vault, words[0])
		if err != nil {
			return err
		}
		if err := sshkeys.Delete(env.Vault, words[0]); err != nil {
			return err
		}
		env.record("ssh_key_deleted", k)
		fmt.Fprintf(env.Out, "deleted %s (%s)\n", k.Name, k.Fingerprint)
		return nil
	case "public":
		k, err := sshkeys.Get(env.Vault, words[0])
		if err != nil {
			return err
		}
		fmt.Fprintln(env.Out, k.AuthorizedKey())
		return nil
	}
	keys, err := sshkeys.List(env.Vault)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Fprintln(env.Out, "no SSH keys: `securl ssh generate <name>` or `securl ssh import <name> <file>`")
	}
	for _, k := range keys {
		approved := ""
		if k.Approved {
			approved = "approved"
		}
		fmt.Fprintf(env.Out, "%-24s %-20s %-10s %s %s\n", k.Name, k.Type, k.Policy, k.Fingerprint, approved)
	}
	return nil
}

func (e *Env) secret(label string) (string, error) {
	if e.ReadSecret == nil {
		return "", errors.New("this command needs a terminal: a person types the passphrase")
	}
	hidden.Ask(e.Err, label+": ")
	s, err := e.ReadSecret()
	fmt.Fprintln(e.Err)
	return s, err
}

func (e *Env) open() error {
	pass, err := e.secret("Vault passphrase")
	if err != nil {
		return err
	}
	return e.Vault.Unlock(pass)
}

func (e *Env) record(event string, k sshkeys.Key) {
	if !e.Config.Audit.On() {
		return
	}
	log, err := audit.Open(e.Config.Audit.File, func(f string, a ...any) { fmt.Fprintf(e.Err, f+"\n", a...) })
	if err != nil {
		fmt.Fprintf(e.Err, "securl ssh: the audit log could not be opened: %v\n", err)
		return
	}
	log.Record(audit.Event{Event: event, Site: k.Name, Arguments: map[string]any{"fingerprint": k.Fingerprint, "policy": string(k.Policy)}})
}

func (e *Env) show(k sshkeys.Key) {
	fmt.Fprintf(e.Out, "%s %s %s\n%s\n", k.Name, k.Type, k.Fingerprint, k.AuthorizedKey())
}

func (e *Env) importKey(name, path, comment string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	file, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return err
	}
	defer clear(file)
	if len(file) > maxKeyFile {
		return errors.New("the file is too large to be a private key")
	}
	k, err := sshkeys.Import(e.Vault, name, comment, file, nil)
	if errors.Is(err, sshkeys.ErrNeedsPassphrase) {
		var pass string
		if pass, err = e.secret("Passphrase of the key file"); err != nil {
			return err
		}
		k, err = sshkeys.Import(e.Vault, name, comment, file, []byte(pass))
	}
	if err != nil {
		return err
	}
	e.record("ssh_key_imported", k)
	e.show(k)
	fmt.Fprintf(e.Err, "\nThe file %s still holds the private key: delete it once you have checked the key works.\n", path)
	return nil
}

func (e *Env) export(name, path string, unencrypted bool) error {
	var passphrase []byte
	if !unencrypted {
		first, err := e.secret("New passphrase for the file")
		if err != nil {
			return err
		}
		again, err := e.secret("Repeat it")
		if err != nil {
			return err
		}
		if first != again {
			return errors.New("the two entries differ; nothing was written")
		}
		if strings.TrimSpace(first) == "" || len(first) < 8 {
			return errors.New("use at least 8 characters, or --unencrypted to write the key in the clear; nothing was written")
		}
		passphrase = []byte(first)
	}
	file, k, err := sshkeys.Export(e.Vault, name, passphrase)
	if err != nil {
		return err
	}
	defer clear(file)
	// O_EXCL: an existing file, or a link put where the file would go, is never written through.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("the output must be a new file: %w", err)
	}
	_, err = f.Write(file)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return err
	}
	e.record("ssh_key_exported", k)
	how := "encrypted under the passphrase you typed"
	if unencrypted {
		how = "NOT encrypted: anyone who reads it can use the key"
	}
	fmt.Fprintf(e.Out, "wrote %s (%s), %s\n", path, k.Fingerprint, how)
	return nil
}
