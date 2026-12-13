package mcpserver

import (
	"errors"

	"github.com/LeafAI/securl/internal/remember"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/vault"
)

// Only the sealed page can select a shared login. Never accept a profile name
// from session_open, infer membership from a host, or fall back to typed values.
func (a *setupAsker) setLogin(values site.Credentials) error {
	action, name := values["login_action"], values["login_name"]
	user, password := values["username"], values["password"]
	if action == "" && name == "" {
		if user == "" || password == "" {
			return site.ErrBadCredentials
		}
		a.record.Username, a.record.Password = user, password
		return nil
	}
	if !a.consent || name == "" {
		return errors.New("sharing requires explicit enrollment")
	}
	switch action {
	case "JOIN":
		if user != "" || password != "" {
			return errors.New("choose either a shared login or typed credentials")
		}
		return a.record.Join(a.vault, name)
	case "SHARE":
		if user == "" || password == "" {
			return site.ErrBadCredentials
		}
		a.record.Username, a.record.Password = user, password
		return a.record.Share(name)
	}
	return errors.New("invalid shared login action")
}

// Stage changes on a copy. The original record remains the compare-and-swap
// condition until the site has accepted the entire login, including any MFA.
func changeCredential(v *vault.Vault, old *remember.Record, fields site.Credentials) (*remember.Record, error) {
	if fields["confirm"] != "SET_TOTP" && (fields["remember_totp"] != "" || fields["totp_secret"] != "") {
		return nil, errors.New("conflicting TOTP choices")
	}
	if fields["confirm"] != "ROTATE" && (fields["username"] != "" || fields["password"] != "") {
		return nil, errors.New("conflicting login choices")
	}
	next := *old
	switch fields["confirm"] {
	case "SHARE":
		if err := next.Share(fields["login_name"]); err != nil {
			return nil, err
		}
	case "JOIN":
		if err := next.Join(v, fields["login_name"]); err != nil {
			return nil, err
		}
	case "ROTATE":
		if old.Group == "" || fields["username"] == "" || fields["password"] == "" {
			return nil, errors.New("shared login update requires both username and password")
		}
		next.Username, next.Password = fields["username"], fields["password"]
	case "SET_TOTP":
		seed, err := rememberedTOTP(fields, true)
		if err != nil {
			return nil, err
		}
		if len(seed) == 0 {
			return nil, errors.New("explicit TOTP storage consent required")
		}
		next.Secret = seed
	case "CLEAR_TOTP":
		next.Secret = nil
	default:
		return nil, errors.New("approval not confirmed")
	}
	return &next, nil
}
