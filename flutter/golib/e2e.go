//go:build securl_e2e

package main

import (
	"net/http"
	"os"
	"runtime"
)

// Only for the end-to-end test (internal/approverapp/e2e): every request goes to the fake Zulip on the machine that runs the test.
func init() { app.HTTP = &http.Client{Transport: toFake{}} }

type toFake struct{}

func (toFake) RoundTrip(r *http.Request) (*http.Response, error) {
	host := "127.0.0.1:18765"
	if runtime.GOOS == "android" && os.Getenv("SECURL_E2E_HOST") == "" {
		host = "10.0.2.2:18765"
	}
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = "http", host
	return http.DefaultTransport.RoundTrip(r)
}
