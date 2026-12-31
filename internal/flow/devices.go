package flow

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/LeafAI/securl/internal/device"
	"github.com/LeafAI/securl/internal/site"
	"github.com/LeafAI/securl/internal/web"
)

// WakeField is where an answer of the step "vault" from a device has the key that opens an idle vault. A device is never asked for the
// passphrase.
const WakeField = "wake"

var (
	userField   = device.Field{Name: "username", Label: "Username"}
	passField   = device.Field{Name: "password", Label: "Password", Secret: true}
	saveTOTP    = device.Field{Name: "remember_totp", Label: "Remember TOTP", Check: true, Optional: true}
	totpSecret  = device.Field{Name: "totp_secret", Label: "Upstream TOTP setup secret (Base32)", Secret: true, Requires: "remember_totp"}
	sharedField = device.Field{Name: "login_name", Label: "Shared login name"}
)

func (f *Flow) askDevices(ctx context.Context, devices Devices, mode string, fields []site.Field, addr site.OpenAddress) (site.Credentials, error) {
	f.rounds++
	r := f.deviceRequest(mode, fields, addr)
	expires := time.Now().Add(f.m.cfg.TTL)
	if cb := f.m.cfg.OnRound; cb != nil {
		cb(f, mode, f.rounds)
	}
	f.set(Snapshot{Phase: "waiting_human", Mode: mode, Round: f.rounds, ExpiresAt: expires})
	f.logf("waiting for a device: %s round %d (%s)", f.Base.Host, f.rounds, mode)
	a, d, err := devices.Ask(ctx, r, f.m.cfg.TTL)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, context.DeadlineExceeded):
		return nil, ErrHumanTimeout
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrNotify, err)
	}
	f.lastly = mode
	if cb := f.m.cfg.OnDevice; cb != nil {
		cb(f, d, mode, f.rounds)
	}
	if a.Action != device.Approve {
		return nil, &RejectedError{Reason: cut(a.Reason, 500)}
	}
	f.set(Snapshot{Phase: "working", Mode: mode, Round: f.rounds})
	return credentials(r, fields, a)
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// credentials takes from an answer what was asked for, and nothing else.
func credentials(r device.Request, fields []site.Field, a device.Answer) (site.Credentials, error) {
	out := site.Credentials{}
	asked := r.Fields
	if len(r.Choices) > 0 {
		found := false
		for _, c := range r.Choices {
			if c.Value == a.Choice {
				asked, found = append(append([]device.Field(nil), asked...), c.Fields...), true
			}
		}
		if !found {
			return nil, fmt.Errorf("%w: the device chose something that was not offered", site.ErrLoginRejected)
		}
		out["confirm"] = a.Choice
		if a.Choice == "SET_TOTP" {
			out["remember_totp"] = "yes"
		}
	}
	for _, x := range asked {
		if v, ok := a.Fields[x.Name]; ok {
			out[x.Name] = v
		}
	}
	for _, x := range fields {
		if x.Word != "" {
			out[x.Name] = x.Word
		}
	}
	if r.Mode == "vault" {
		out[WakeField] = base64.StdEncoding.EncodeToString(a.Wake)
	}
	return out, nil
}

// deviceRequest describes a round completely, so that the app needs to know no step by name.
func (f *Flow) deviceRequest(mode string, fields []site.Field, addr site.OpenAddress) device.Request {
	r := device.Request{Host: f.m.cfg.Origin.Hostname, Title: "Login request", Site: site.Key(f.Base), Mode: mode, Round: f.rounds,
		Reason: cut(f.Reason, 200), Detail: cut(f.Detail, maxDetail), Warning: "If you did not expect this, reject it.", Open: addr.URL, OpenAt: addr.Host}
	if p := f.purpose(); p != nil {
		r.Title, r.Site, r.Warning = p.Heading, "", "If you did not start this yourself, reject it."
	}
	if f.lastly == mode {
		r.Note = "This is asked for again: the last answer may not have been right."
	}
	if managedStep(mode) {
		grant := "Agents may then use this site for " + f.m.grant().String() + "."
		if f.CredentialOrigin != nil {
			grant += " You sign in at " + site.Key(f.CredentialOrigin) + "."
		}
		r.Detail = strings.TrimSpace(r.Detail + " " + grant)
	}
	switch mode {
	case "login":
		r.Fields = []device.Field{userField, passField}
	case "totp":
		r.Fields = []device.Field{{Name: "code", Label: "One-time code"}}
	case "credential_setup", web.ModeSetupExtras:
		save := saveTOTP
		save.Requires = "remember"
		r.Fields = []device.Field{userField, passField, {Name: "remember", Label: "Remember credentials in securl's vault", Check: true, Optional: true}, save, totpSecret}
	case "credential_replace", web.ModeReplaceExtras:
		r.Fields = []device.Field{userField, passField, saveTOTP, totpSecret}
	case "credential_totp":
		r.Fields = []device.Field{saveTOTP, totpSecret, {Name: "code", Label: "One-time code (not saved)", Unless: "remember_totp"}}
	case web.ModeOAuthPaste:
		r.Fields = []device.Field{{Name: "callback_url", Label: "The address your browser ended on", Secret: true}}
	case "daily_approval", "shared_approval":
		r.Choices = approvalChoices(mode == "shared_approval")
	case "vault":
	default:
		for _, x := range fields {
			if x.Word == "" {
				r.Fields = append(r.Fields, device.Field{Name: x.Name, Label: x.Label, Secret: x.Secret, Image: x.Image})
			} else {
				r.Detail = strings.TrimSpace(r.Detail + "\n" + strings.TrimPrefix(x.Label, "Type "+x.Word+" "))
			}
		}
	}
	if mode == web.ModeSetupExtras || mode == web.ModeReplaceExtras {
		for _, x := range linkFields(mode, fields) {
			r.Fields = append(r.Fields, device.Field{Name: x.Name, Label: x.Label, Secret: true})
		}
	}
	return r
}

func approvalChoices(shared bool) []device.Choice {
	totp := totpSecret
	totp.Requires = ""
	list := []device.Choice{{Value: "APPROVE", Label: "Approve this site"}, {Value: "REPLACE", Label: "Use another username and password"}}
	if shared {
		list = append(list, device.Choice{Value: "ROTATE", Label: "Change the shared login", Warning: "This changes the username and password for every linked site.", Fields: []device.Field{userField, passField}})
	} else {
		list = append(list, device.Choice{Value: "SHARE", Label: "Share this saved login", Fields: []device.Field{sharedField}},
			device.Choice{Value: "JOIN", Label: "Use an existing shared login", Warning: "The shared username and password will be sent to this site.", Fields: []device.Field{sharedField}})
	}
	return append(list, device.Choice{Value: "SET_TOTP", Label: "Save or replace the TOTP secret", Fields: []device.Field{totp}},
		device.Choice{Value: "CLEAR_TOTP", Label: "Remove the saved TOTP secret", Warning: "The next sign-in may ask for a code."},
		device.Choice{Value: "FORGET", Label: "Forget the saved login", Warning: "The saved username and password are deleted."})
}
