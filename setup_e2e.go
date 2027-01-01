//go:build securl_e2e && unix

package main

import "net/http"

// Only for the end-to-end test of setup (internal/setup/e2e): Zulip is a fake on this machine.
func init() { setupHTTP = &http.Client{Transport: toFakeZulip{}} }

type toFakeZulip struct{}

func (toFakeZulip) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = "http", "127.0.0.1:18765"
	return http.DefaultTransport.RoundTrip(r)
}
