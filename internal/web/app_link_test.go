package web_test

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/LeafAI/securl/internal/web"
)

// appAddress is the page's own function, cut out of securl.js and run in Node: the address that hands a request to the app.
func appAddress(t *testing.T, fragments ...string) []string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not available")
	}
	src, err := os.ReadFile("static/securl.js")
	if err != nil {
		t.Fatal(err)
	}
	_, s, ok := strings.Cut(string(src), "// ---- the paired app ----")
	s, _, ok2 := strings.Cut(s, "// ---- end of the paired app ----")
	if !ok || !ok2 {
		t.Fatal("appAddress is not where the test looks for it")
	}
	in, _ := json.Marshal(fragments)
	out, err := exec.Command("node", "-e", s+"\nconsole.log(JSON.stringify("+string(in)+".map(appAddress)))").Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var res []string
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

func TestThePageHandsTheAppTheLinkUnchanged(t *testing.T) {
	r := web.Round{Site: "https://a.example | Grant: 24h0m0s", Mode: "daily_approval", N: 1, APIBase: "https://t.example/x", PublicKey: []byte{1, 2, 250},
		Fingerprint: "AB", Password: []byte("0123"), AppOnly: true, Extra: url.Values{"ar": {"read & write, 100% “safe”\n#x"}}}
	_, frag, _ := strings.Cut(web.Link("https://p.example/", r), "#")
	if q, _ := url.ParseQuery(frag); q.Get("v") != web.LinkVersionApp || q.Get("ar") != r.Extra.Get("ar") {
		t.Fatalf("%v", q)
	}
	got := appAddress(t, frag, "#"+frag, "v=3&x=<b>", "v=3&x=a b", "v=3&x='\"", "")
	if got[0] != "securl-approver://request?"+frag || got[1] != got[0] {
		t.Errorf("%q", got[:2])
	}
	for i, g := range got[2:] {
		if g != "" {
			t.Errorf("%d: %q", i, g)
		}
	}
}
