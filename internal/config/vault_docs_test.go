package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// The guide shows every key of a vault_sites entry: a key the code has and the guide lacks is a switch the owner cannot find.
func TestTheGuideShowsEveryKeyOfAVaultSite(t *testing.T) {
	b, err := os.ReadFile("../../docs/OPERATING.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	i := strings.Index(doc, "### Vault, signed in to with LDAP")
	if i < 0 {
		t.Fatal("the guide has no section for Vault")
	}
	sec := doc[i:]
	if j := strings.Index(sec[10:], "\n### "); j >= 0 {
		sec = sec[:j+10]
	}
	typ := reflect.TypeOf(VaultSite{})
	for n := 0; n < typ.NumField(); n++ {
		key, _, _ := strings.Cut(typ.Field(n).Tag.Get("yaml"), ",")
		if !strings.Contains(sec, key+":") {
			t.Errorf("the guide does not show the key %q", key)
		}
	}
}
