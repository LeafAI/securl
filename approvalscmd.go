package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/audit"
	"github.com/LeafAI/securl/internal/config"
	"github.com/LeafAI/securl/internal/hidden"
	"github.com/LeafAI/securl/internal/vault"
)

const approvalsPolicyUsage = `usage: securl approvals policy <kind> <mode>

  kind   web (websites) or ssh (SSH keys)
  mode   shared       the approvals end together with those of every other shared kind
         separate     they have a period of their own
         always-ask   every use is asked for (ssh only)

It asks for the passphrase of the vault and needs a terminal. The approvals of the kind end when its mode changes.`

// runApprovalsPolicy is a command of its own and not a tool: it can make approvals last longer, so it needs a person.
func runApprovalsPolicy(args []string) int {
	rest, path := withoutConfig(args)
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "securl approvals: "+err.Error())
		return 1
	}
	return approvalsPolicy(rest, cfg, vault.New(cfg.Vault.Dir), os.Stdout, os.Stderr, terminalSecret())
}

func approvalsPolicy(args []string, cfg *config.Config, v *vault.Vault, out, errOut io.Writer, secret func() (string, error)) int {
	if len(args) != 2 {
		fmt.Fprintln(errOut, approvalsPolicyUsage)
		return 2
	}
	kind, err := approval.ParseKind(args[0])
	if err != nil {
		fmt.Fprintf(errOut, "securl approvals: %v\n", err)
		return 2
	}
	mode, err := approval.ParseMode(kind, args[1])
	if err != nil {
		fmt.Fprintf(errOut, "securl approvals: %v\n", err)
		return 2
	}
	if err := setApprovalMode(cfg, v, kind, mode, errOut, secret); err != nil {
		fmt.Fprintf(errOut, "securl approvals: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "%s: %s (its earlier approvals have ended)\n", kind, mode)
	return 0
}

func setApprovalMode(cfg *config.Config, v *vault.Vault, kind approval.Kind, mode approval.Mode, errOut io.Writer, secret func() (string, error)) error {
	if secret == nil {
		return errors.New("this command needs a terminal: a person types the passphrase")
	}
	hidden.Ask(errOut, "Vault passphrase: ")
	pass, err := secret()
	fmt.Fprintln(errOut)
	if err != nil {
		return err
	}
	if err := v.Unlock(pass); err != nil {
		return err
	}
	defer v.Lock()
	if err := approval.SetMode(v, kind, mode, time.Now()); err != nil {
		return err
	}
	if !cfg.Audit.On() {
		return nil
	}
	log, err := audit.Open(cfg.Audit.File, func(f string, a ...any) { fmt.Fprintf(errOut, f+"\n", a...) })
	if err != nil {
		fmt.Fprintf(errOut, "securl approvals: the audit log could not be opened: %v\n", err)
		return nil
	}
	log.Record(audit.Event{Event: "approval_policy", Arguments: map[string]any{"kind": string(kind), "mode": string(mode)}})
	return nil
}
