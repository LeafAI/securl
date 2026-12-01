package web_test

import (
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/web"
)

const (
	testAuthorize = "https://accounts.example/o/oauth2/v2/auth?client_id=ID-123&state=STATE-456&response_type=code&redirect_uri=https%3A%2F%2Fdocs.example%2Fcb"
	testIDPHost   = "accounts.example"
)

func pasteRound() web.Round {
	return web.Round{Site: "docs.example", Mode: web.ModeOAuthPaste, N: 1, APIBase: "https://abc.example/0123", PublicKey: []byte("k"),
		Fingerprint: strings.Repeat("AB", 20), Password: make([]byte, 32), Authorize: testAuthorize, IDPHost: testIDPHost,
		LinkCodes: []string{"11111111"}, LinkDigits: 8}
}

// The page is given an address to show and link: the one step that does it, so it is the one that is held to the strictest rules.
// The address is in the encrypted part of the link, with the host it must be at; the clear part of the link has neither, and has no
// field list (the two fields of the step are fixed on the page, and a link may not name others).
func TestTheOAuthPasteLinkCarriesTheAddressOnlyEncrypted(t *testing.T) {
	link, err := web.LinkChecked("https://page.example/", pasteRound())
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"accounts.example", "STATE-456", "ID-123", "oauth2", testAuthorize} {
		if strings.Contains(link, leak) {
			t.Errorf("the link contains %q in the clear", leak)
		}
	}
	v := fragmentOf(t, link)
	if v.Get("mode") != web.ModeOAuthPaste || v.Get("e") == "" || v.Get("c") != "8" {
		t.Errorf("mode %q, e %q, c %q", v.Get("mode"), v.Get("e"), v.Get("c"))
	}
	if v.Has("fields") || v.Has("site") || v.Has("u") || v.Has("s") || v.Has("a") || v.Has("h") {
		t.Errorf("the clear part of the link has more than it should: %v", v)
	}
}

// A link that is not encrypted is refused for this step. A plain link would put the address in the DingTalk message in the clear, and
// would make the person believe it is hidden: the step needs the unlock factor, and says so.
func TestTheOAuthPasteStepIsNeverMadeWithoutAnEncryptedLink(t *testing.T) {
	r := pasteRound()
	r.LinkCodes, r.LinkDigits = nil, 0
	if link, err := web.LinkChecked("https://page.example/", r); err == nil {
		t.Fatalf("a plain link was made for the step: %s", link)
	} else if !strings.Contains(err.Error(), "link_totp") {
		t.Errorf("the error does not say what to switch on: %v", err)
	}
}

// Without an address, or without the host it must be at, there is nothing for the page to show or to check it against.
func TestTheOAuthPasteStepNeedsTheAddressAndItsHost(t *testing.T) {
	for name, mut := range map[string]func(*web.Round){
		"no address": func(r *web.Round) { r.Authorize = "" },
		"no host":    func(r *web.Round) { r.IDPHost = "" },
	} {
		r := pasteRound()
		mut(&r)
		if _, err := web.LinkChecked("https://page.example/", r); err == nil {
			t.Errorf("%s: a link was made", name)
		}
	}
}

// No other step carries an address: a round of any other mode that is given one does not put it in the link.
func TestNoOtherStepCarriesAnAuthorizationAddress(t *testing.T) {
	for _, mode := range []string{"login", "totp", "custom", "credential_setup", "credential_setup_x", "daily_approval", "vault"} {
		r := pasteRound()
		r.Mode = mode
		if _, err := web.LinkChecked("https://page.example/", r); err == nil {
			t.Errorf("%s: a link with an authorization address was made for a step that does not take one", mode)
		}
	}
}

func TestOnlyTheOAuthPasteStepHasItsOwnFieldsAndNoneFromTheLink(t *testing.T) {
	if web.CarriesFields(web.ModeOAuthPaste) {
		t.Error("the oauth_paste step carries a field list: its two fields are fixed on the page")
	}
}

// The rule is for the one step and costs every other step nothing: a plain link of any other mode, with no address, is made as it
// always was, and for a link that is encrypted or not.
func TestEveryOtherStepStillMakesItsLinkWithNoAddress(t *testing.T) {
	for _, mode := range []string{"login", "totp", "custom", "credential_setup", "credential_replace", "credential_totp", "credential_setup_x", "daily_approval", "vault"} {
		for _, enc := range []bool{false, true} {
			r := pasteRound()
			r.Mode, r.Authorize, r.IDPHost = mode, "", ""
			if !enc {
				r.LinkCodes, r.LinkDigits = nil, 0
			}
			link, err := web.LinkChecked("https://page.example/", r)
			if err != nil {
				t.Errorf("%s (encrypted %v): %v", mode, enc, err)
				continue
			}
			if v := fragmentOf(t, link); v.Has("a") || v.Has("h") {
				t.Errorf("%s: the link carries an address parameter: %v", mode, v)
			}
		}
	}
}

// The step needs the address AND its host, and each is refused on its own account, with the same words, so a check for one cannot be
// covered by the check for the other.
func TestTheOAuthPasteStepRefusesAnAddressWithoutItsHostAndTheHostWithoutItsAddress(t *testing.T) {
	for name, mut := range map[string]func(*web.Round){
		"the host is missing":    func(r *web.Round) { r.IDPHost = "" },
		"the address is missing": func(r *web.Round) { r.Authorize = "" },
		"both are missing":       func(r *web.Round) { r.Authorize, r.IDPHost = "", "" },
	} {
		r := pasteRound()
		mut(&r)
		_, err := web.LinkChecked("https://page.example/", r)
		if err == nil || !strings.Contains(err.Error(), "needs the authorization address and the host") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An encrypted link needs the codes AND the length of the code the person types: either one alone is not a way to encrypt.
func TestTheOAuthPasteStepNeedsTheCodesOrTheLengthToEncryptNotNeitherAndNotOneAlone(t *testing.T) {
	r := pasteRound()
	r.LinkCodes, r.LinkDigits = nil, 0
	if _, err := web.LinkChecked("https://page.example/", r); err == nil || !strings.Contains(err.Error(), "link_totp") {
		t.Errorf("neither: %v", err)
	}
	for name, mut := range map[string]func(*web.Round){
		"codes with no length":   func(r *web.Round) { r.LinkDigits = 0 },
		"a length with no codes": func(r *web.Round) { r.LinkCodes = nil },
	} {
		rr := pasteRound()
		mut(&rr)
		if link, err := web.LinkChecked("https://page.example/", rr); err == nil {
			t.Errorf("%s: a link was made: %s", name, link)
		}
	}
}

// Half an address is an address too: a step that is not the one that takes it is refused for the address alone and for the host alone,
// and not only when both are given.
func TestNoOtherStepTakesHalfAnAddressEither(t *testing.T) {
	for name, mut := range map[string]func(*web.Round){
		"the address alone": func(r *web.Round) { r.IDPHost = "" },
		"the host alone":    func(r *web.Round) { r.Authorize = "" },
	} {
		for _, mode := range []string{"login", "custom", "credential_setup_x", "vault"} {
			r := pasteRound()
			r.Mode = mode
			mut(&r)
			if _, err := web.LinkChecked("https://page.example/", r); err == nil || !strings.Contains(err.Error(), "only for the oauth_paste step") {
				t.Errorf("%s, %s: %v", mode, name, err)
			}
		}
	}
}

// An encrypted link is the codes AND the length of the one the person types (the flow always sets both, together). With the length and
// no codes, nothing could open the link, and with the codes and no length the page would not know how many digits to ask for: the
// seal refuses the first, and the length is checked for the second. Neither is made.
func TestAnEncryptedLinkWithOnlyOneOfItsTwoPartsIsNotMade(t *testing.T) {
	r := pasteRound()
	r.LinkDigits = 0
	if link, err := web.LinkChecked("https://page.example/", r); err == nil {
		t.Errorf("codes with no length: %s", link)
	}
	r = pasteRound()
	r.LinkCodes = nil
	if link, err := web.LinkChecked("https://page.example/", r); err == nil {
		t.Errorf("a length with no codes: %s", link)
	}
}

// The codes with no length of the code the person types, for a step that is not the oauth_paste one: the link is not made as a plain
// link (which would show the person a link whose parameters are in the clear, when the codes say they were to be hidden), it is not made.
func TestCodesWithNoLengthIsNeverMadeIntoAPlainLinkForAnyStep(t *testing.T) {
	for _, mode := range []string{"login", "custom", "credential_setup_x", "vault", "oauth_paste"} {
		r := pasteRound()
		r.Mode = mode
		if mode != "oauth_paste" {
			r.Authorize, r.IDPHost = "", ""
		}
		r.LinkDigits = 0 // codes, and no length
		if link, err := web.LinkChecked("https://page.example/", r); err == nil {
			t.Errorf("%s: a link was made: %s", mode, link)
		}
	}
}
