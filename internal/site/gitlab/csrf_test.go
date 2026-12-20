package gitlab

import (
	"reflect"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

// GitLab's Rails checks the token of a write against the session, and the token is in the <meta name="csrf-token"> of any page: the
// driver names the header, the tag and a page that always has it, so that securl can make a write the way the browser does.
func TestGitLabWantsTheTokenOfAPageInTheHeaderOfEveryWrite(t *testing.T) {
	c, ok := any(&driver{}).(site.CSRF)
	if !ok {
		t.Fatal("the GitLab driver does not implement site.CSRF")
	}
	want := &site.CSRFRule{Header: "X-CSRF-Token", Meta: "csrf-token", Prime: "/help"}
	if got := c.CSRFRule(); !reflect.DeepEqual(got, want) {
		t.Errorf("rule %+v, want %+v", got, want)
	}
}
