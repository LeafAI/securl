package oauth2flow

import (
	"errors"
	"testing"

	"github.com/LeafAI/securl/internal/site"
)

// GitLab may hand the code back in a "Redirecting" page it answers with 200, after a first-time approval or without one.
func TestLoginFollowsGitLabsRedirectingPage(t *testing.T) {
	for name, o := range map[string]gitlabOpts{"already approved": {redirectPage: true}, "after approving": {redirectPage: true, consent: true}} {
		t.Run(name, func(t *testing.T) {
			s := newStack(t, o, albOpts{}, nil)
			sess, err := s.login(t, goodAnswers())
			if err != nil {
				t.Fatal(err)
			}
			if !has(cookieNames(sess), "AWSELBAuthSessionCookie-0") {
				t.Errorf("no session cookie: %v", cookieNames(sess))
			}
		})
	}
}

// The page is only followed back to the site, with the state of the request that was made.
func TestRedirectingPageThatPointsElsewhereIsRefused(t *testing.T) {
	for name, target := range map[string]string{
		"another host":   "http://evil.example/oauth2/idpresponse?code=c&state=STATE",
		"another state":  "",
		"no code at all": "",
	} {
		t.Run(name, func(t *testing.T) {
			s := newStack(t, gitlabOpts{redirectPage: true}, albOpts{}, nil)
			switch name {
			case "another state":
				s.gl.o.pageTarget = s.alb.base() + "/oauth2/idpresponse?code=c&state=someone-elses"
			case "no code at all":
				s.gl.o.pageTarget = s.alb.base() + "/oauth2/idpresponse?state=STATE"
			default:
				s.gl.o.pageTarget = target
			}
			_, err := s.login(t, goodAnswers())
			if !errors.Is(err, site.ErrLoginRejected) {
				t.Fatalf("err = %v", err)
			}
			if _, callbacks := s.alb.counts(); callbacks != 0 {
				t.Error("the page was followed")
			}
		})
	}
}
