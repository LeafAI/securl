package web_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/browsertest"
)

func pasteRig(t *testing.T, authorize, idpHost string) *rig {
	t.Helper()
	return newRigAuthorize(t, "docs.example", "oauth_paste", nil, nil, []string{"11111111", "22222222"}, 8, authorize, idpHost)
}

const unlockPaste = `{"unlock":"22222222"}`

type anchor = struct {
	Href   string `json:"href"`
	Text   string `json:"text"`
	Rel    string `json:"rel"`
	Target string `json:"target"`
	Hidden bool   `json:"hidden"`
}

func visible(as []anchor) []anchor {
	var out []anchor
	for _, a := range as {
		if !a.Hidden {
			out = append(out, a)
		}
	}
	return out
}

// The page shows the address whole, so that the person can read what they are about to open, and the host of it on a line of its own;
// and offers one link that opens exactly that address, in a new tab that cannot reach back into this page.
func TestBrowserTheOAuthPasteStepShowsTheWholeAddressItsHostAndOneLinkToIt(t *testing.T) {
	r := pasteRig(t, testAuthorize, testIDPHost)
	res := browsertest.Drive(t, r.dir, r.frag, "unlock-probe", unlockPaste, "")
	if len(res.Errors) > 0 {
		t.Fatalf("page errors: %v", res.Errors)
	}
	if res.AuthorizeShown != testAuthorize {
		t.Errorf("the page shows %q, want the whole address %q", res.AuthorizeShown, testAuthorize)
	}
	if res.AuthorizeHost != testIDPHost {
		t.Errorf("the host line is %q, want %q", res.AuthorizeHost, testIDPHost)
	}
	as := visible(res.Anchors)
	if len(as) != 1 {
		t.Fatalf("%d links on the page, want exactly one: %+v", len(as), as)
	}
	a := as[0]
	if a.Href != testAuthorize || a.Target != "_blank" || a.Rel != "noopener noreferrer" {
		t.Errorf("link %+v", a)
	}
	if a.Text != "Open the sign-in address" {
		t.Errorf("the link text is %q: it is fixed on the page, and never taken from the link", a.Text)
	}
	if res.OAuthBoxHidden {
		t.Error("the box with the address is hidden")
	}
}

// One box, a secret, and nothing the link could add: the step's field is fixed on the page.
func TestBrowserTheOAuthPasteStepAsksForOneSecretBoxForTheAddressPastedBack(t *testing.T) {
	r := pasteRig(t, testAuthorize, testIDPHost)
	res := browsertest.Drive(t, r.dir, r.frag, "unlock-probe", unlockPaste, "")
	if len(res.FieldLabels) != 1 || !strings.Contains(res.FieldLabels[0], "address your browser ended on") {
		t.Errorf("labels %q", res.FieldLabels)
	}
	if strings.Join(res.FieldTypes, ",") != "password" {
		t.Errorf("types %v: the pasted address holds the code, so it is a secret", res.FieldTypes)
	}
	for _, ac := range res.Autocomplete {
		if ac != "off" {
			t.Errorf("autocomplete %q", ac)
		}
	}
}

// The page does not show a link for an address it should not: not https, a user name in it, a part after #, or another host than the
// one the link says it must be at. It says why, shows no link, and lets nothing be submitted.
func TestBrowserAnAddressThatIsNotWhatItClaimsIsNeverShownAsALink(t *testing.T) {
	for name, tc := range map[string]struct{ authorize, host string }{
		"http, not https":           {"http://accounts.example/o?x=1", "accounts.example"},
		"another host than claimed": {"https://evil.example/o?x=1", "accounts.example"},
		"a lookalike host":          {"https://accounts.example.evil.test/o", "accounts.example"},
		"a prefix lookalike":        {"https://xaccounts.example/o", "accounts.example"},
		"a user name":               {"https://someone@accounts.example/o", "accounts.example"},
		"a user and a password":     {"https://a:b@accounts.example/o", "accounts.example"},
		"a fragment":                {"https://accounts.example/o#x", "accounts.example"},
		"another port":              {"https://accounts.example:8443/o", "accounts.example"},
		"javascript":                {"javascript:alert(1)", "accounts.example"},
		"data":                      {"data:text/html,x", "accounts.example"},
		"not an address":            {"not a url", "accounts.example"},
		"a space in it":             {"https://accounts.example/a b", "accounts.example"},
		"a newline in it":           {"https://accounts.example/a\nb", "accounts.example"},
		"a backslash":               {"https://accounts.example\\@evil.test/o", "accounts.example"},
		"a very long one":           {"https://accounts.example/" + strings.Repeat("a", 5000), "accounts.example"},
	} {
		t.Run(name, func(t *testing.T) {
			r := pasteRig(t, tc.authorize, tc.host)
			res := browsertest.Drive(t, r.dir, r.frag, "unlock-probe", unlockPaste, "")
			if n := len(visible(res.Anchors)); n != 0 {
				t.Errorf("%d links on the page for an address that must not be linked: %+v", n, visible(res.Anchors))
			}
			if !res.OAuthBoxHidden && res.AuthorizeShown != "" {
				t.Errorf("the address was shown: %q", res.AuthorizeShown)
			}
			if strings.TrimSpace(res.Msg) == "" {
				t.Error("the page does not say why")
			}
			if len(res.FieldLabels) != 0 {
				t.Errorf("a form is shown: %v", res.FieldLabels)
			}
			if !res.MainHidden {
				t.Error("the main block of the page (the key code, the table, the form with its Submit) is still shown for an address that is refused")
			}
		})
	}
}

// A port is allowed when the link says the host has one: the page compares what it was told with what it shows.
func TestBrowserAHostWithAPortIsHeldToThatPort(t *testing.T) {
	r := pasteRig(t, "https://accounts.example:8443/o?x=1", "accounts.example:8443")
	res := browsertest.Drive(t, r.dir, r.frag, "unlock-probe", unlockPaste, "")
	if len(visible(res.Anchors)) != 1 || res.AuthorizeHost != "accounts.example:8443" {
		t.Errorf("%+v host %q", visible(res.Anchors), res.AuthorizeHost)
	}
}

// A hostile link may leave out the encryption: the page must refuse the step then, whatever else it carries, and say that it is the
// encryption that is missing (not some other reason that would have stopped it anyway), and show no address.
func TestBrowserTheOAuthPasteStepIsRefusedInAPlainLink(t *testing.T) {
	r := pasteRig(t, testAuthorize, testIDPHost)
	plain := r.mutate(func(v url.Values) {
		v.Del("e")
		v.Del("c")
		v.Set("site", "docs.example")
		v.Set("u", "https://abc.example/0123")
		v.Set("s", strings.Repeat("A", 43))
	})
	res := browsertest.Drive(t, r.dir, plain, "refuse", "", "")
	if !res.MainHidden || !strings.Contains(res.Msg, "needs an encrypted link") {
		t.Errorf("the page did not refuse a plain oauth_paste link for want of the encryption: %q (main hidden: %v)", res.Msg, res.MainHidden)
	}
	if n := len(visible(res.Anchors)); n != 0 || res.AuthorizeShown != "" {
		t.Errorf("%d links, address %q", n, res.AuthorizeShown)
	}
}

// A link that has only half of the encryption (the blob without its code length, or the length without the blob) is not an encrypted
// link, and for this step the page says so in the step's own words, not only that something is incomplete.
func TestBrowserTheOAuthPasteStepNeedsBothPartsOfTheEncryption(t *testing.T) {
	for name, drop := range map[string]string{"no code length": "c", "no blob": "e"} {
		t.Run(name, func(t *testing.T) {
			r := pasteRig(t, testAuthorize, testIDPHost)
			res := browsertest.Drive(t, r.dir, r.mutate(func(v url.Values) { v.Del(drop) }), "refuse", "", "")
			if !res.MainHidden || !strings.Contains(res.Msg, "needs an encrypted link") {
				t.Errorf("the page said %q", res.Msg)
			}
		})
	}
}

// An address (or its host) in the clear part of a link is refused on its own account, whatever else the link has: an encrypted link
// that also carries one is inconsistent, and the page says so before it asks for any code.
func TestBrowserAnAddressInTheClearPartOfALinkIsRefused(t *testing.T) {
	for name, set := range map[string]func(url.Values){
		"the address": func(v url.Values) { v.Set("a", testAuthorize) },
		"the host":    func(v url.Values) { v.Set("h", testIDPHost) },
		"both":        func(v url.Values) { v.Set("a", testAuthorize); v.Set("h", testIDPHost) },
	} {
		t.Run(name, func(t *testing.T) {
			r := pasteRig(t, testAuthorize, testIDPHost)
			res := browsertest.Drive(t, r.dir, r.mutate(set), "refuse", "", "")
			if !res.MainHidden || !strings.Contains(res.Msg, "an address in the clear") {
				t.Errorf("the page did not refuse it for the address in the clear: %q", res.Msg)
			}
		})
	}
}

// A hostile link cannot give the step a field list of its own: the page refuses the link, shows no form, and no address.
func TestBrowserTheOAuthPasteStepRefusesAFieldListInTheLink(t *testing.T) {
	r := pasteRig(t, testAuthorize, testIDPHost)
	field := browsertestB64([]byte(`[{"name":"extra","label":"Extra","secret":true}]`))
	withFields := r.mutate(func(v url.Values) { v.Set("fields", field) })
	res := browsertest.Drive(t, r.dir, withFields, "refuse", "", "")
	if !res.MainHidden || strings.TrimSpace(res.Msg) == "" {
		t.Errorf("the page did not refuse the link: %+v", res)
	}
	if !strings.Contains(res.Msg, "field list") {
		t.Errorf("the refusal does not say why: %q", res.Msg)
	}
}

// What is pasted back goes only through the sealed envelope, like a password, and arrives under the name the driver reads it by.
func TestBrowserThePastedAddressIsSubmittedOnlyThroughTheSealedEnvelope(t *testing.T) {
	r := pasteRig(t, testAuthorize, testIDPHost)
	cb := "https://docs.example/auth/google.callback?code=CODE-SECRET-9&state=STATE-456"
	res, sub, err := r.drive(r.frag, "unlock-submit", `{"unlock":"22222222","callback_url":"`+cb+`"}`, "")
	if err != nil {
		t.Fatalf("%v (page said %+v)", err, res)
	}
	if sub.Fields["callback_url"] != cb || len(sub.Fields) != 1 {
		t.Errorf("submission %+v", sub.Fields)
	}
	for _, leak := range []string{"CODE-SECRET-9", "STATE-456", "google.callback", "22222222"} {
		if strings.Contains(res.RequestBody, leak) {
			t.Errorf("what the page posted holds %q in the clear: %.100s", leak, res.RequestBody)
		}
	}
}

func TestBrowserNothingIsSentWithoutThePastedAddress(t *testing.T) {
	r := pasteRig(t, testAuthorize, testIDPHost)
	res, _, err := r.drive(r.frag, "unlock-submit", `{"unlock":"22222222"}`, "")
	if err == nil {
		t.Fatal("a submission arrived with no address")
	}
	if res.RequestBody != "" {
		t.Errorf("something was posted: %.80s", res.RequestBody)
	}
}
