// Package proxyurl reads the address of a proxy from a setting, and makes the client that uses it.
package proxyurl

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// Parse reads a proxy setting; an empty one is no proxy. Its errors never repeat the address, which can hold a password.
func Parse(s string) (*url.URL, error) {
	if s == "" {
		return nil, nil
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Hostname() == "" || u.Port() == "":
		return nil, errors.New("give an address like http://127.0.0.1:1080 or socks5://127.0.0.1:1080")
	case u.Scheme != "http" && u.Scheme != "socks5":
		return nil, errors.New("the scheme is http or socks5")
	case u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("give the address only, with no path or query")
	}
	return u, nil
}

// Client sends every request through the proxy s and, when that is empty, directly. The environment's proxy settings are not used.
func Client(s string) (*http.Client, error) {
	u, err := Parse(s)
	if err != nil {
		return nil, err
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy:                 http.ProxyURL(u),
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}}, nil
}

var password = regexp.MustCompile(`(://[^:/@\s]*:)[^/\s]*@`)

// Hide replaces the password of every address in a text.
func Hide(text string) string { return password.ReplaceAllString(text, "${1}****@") }
