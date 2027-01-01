package proxyurl

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, s := range []string{"", "http://127.0.0.1:1080", "socks5://user:pw@proxy.example:1080", "http://127.0.0.1:1080/"} {
		if _, err := Parse(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"127.0.0.1:1080", "http://127.0.0.1", "ftp://u:SECRET@h:1", "http://u:SECRET@h:1/x", "http://u:SECRET@h:x"} {
		if _, err := Parse(s); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestEveryRequestOfTheClientGoesThroughTheProxy(t *testing.T) {
	got := make(chan string, 1)
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Method + " " + r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer p.Close()
	c, err := Client(p.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("https://chat.example.invalid/api"); err == nil {
		t.Error("the proxy refused, and the request succeeded another way")
	}
	if g := <-got; g != "CONNECT chat.example.invalid:443" {
		t.Error(g)
	}
}

func TestHide(t *testing.T) {
	if s := Hide("  proxy: http://me:p@ss:w@h:1 # x"); s != "  proxy: http://me:****@h:1 # x" {
		t.Error(s)
	}
	if s := Hide("site: https://chat.example"); s != "site: https://chat.example" {
		t.Error(s)
	}
}
