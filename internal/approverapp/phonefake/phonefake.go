// Package phonefake is the approver app on a phone without its screen, for tests: it pairs by a code and then approves everything.
package phonefake

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/LeafAI/securl/internal/approverapp"
)

type reply struct {
	Error, Handle, Digits string
	Digest                []byte
	Pairings              []json.RawMessage
	Requests              []json.RawMessage
}

// Scan is the phone: it pairs by the code, then approves what it is asked until ctx ends. It returns the digits it shows.
func Scan(ctx context.Context, t testing.TB, hc *http.Client, code string) string {
	app := &approverapp.App{HTTP: hc}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	call := func(in map[string]any) reply {
		b, _ := json.Marshal(in)
		var r reply
		json.Unmarshal(app.Call(b), &r)
		if r.Error != "" {
			t.Errorf("phone: %v: %s", in["method"], r.Error)
		}
		return r
	}
	send := func(h reply) {
		sig, _ := ecdsa.SignASN1(rand.Reader, k, h.Digest)
		call(map[string]any{"method": "send", "handle": h.Handle, "signature": sig})
	}
	h := call(map[string]any{"method": "pair", "code": code, "name": "Pixel", "sign": spki})
	send(h)
	for ctx.Err() == nil {
		r := call(map[string]any{"method": "paired", "handle": h.Handle})
		if r.Digits == "" {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		for _, p := range r.Pairings {
			go func() {
				seen := map[string]bool{}
				for ctx.Err() == nil {
					for _, q := range call(map[string]any{"method": "read", "pairing": p}).Requests {
						var id struct{ ID string }
						json.Unmarshal(q, &id)
						if !seen[id.ID] {
							seen[id.ID] = true
							send(call(map[string]any{"method": "answer", "pairing": p, "request": q, "answer": map[string]any{"action": "submit"}}))
						}
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()
		}
		return r.Digits
	}
	return ""
}
