package config

import (
	"strings"
	"testing"
	"time"
)

const vaultYAML = `
vault_sites:
  - name: vault-dev
    match_host: vault.dev.corp.example
    environment: dev
    allowed_paths: [secret/data/app, secret/metadata/app]
`

func TestAVaultSiteIsReadFromTheConfigurationWithSafeDefaults(t *testing.T) {
	c, err := parseDB(t, vaultYAML)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.VaultSites) != 1 {
		t.Fatalf("sites: %+v", c.VaultSites)
	}
	v := c.VaultSites[0]
	if v.Name != "vault-dev" || v.MatchHost != "vault.dev.corp.example" || v.Environment != "dev" {
		t.Errorf("parsed wrongly: %+v", v)
	}
	if v.AuthMount != "" || v.AuthMountOrDefault() != "ldap" {
		t.Errorf("the LDAP mount defaults to ldap: %q", v.AuthMountOrDefault())
	}
	if v.Writable() {
		t.Error("a Vault site is read-only unless the owner turns writes on")
	}
	if v.MaxSessionOrDefault() != 8*time.Hour {
		t.Errorf("max_session defaults to 8h: %s", v.MaxSessionOrDefault())
	}
	if v.Namespace != "" {
		t.Errorf("namespace: %q", v.Namespace)
	}
}

func TestAVaultSiteThatTakesChangesSaysSo(t *testing.T) {
	c, err := parseDB(t, "vault_sites:\n  - {name: v, match_host: v.example, environment: test, allowed_paths: [secret/data/x], allow_writes: true, auth_mount: corp-ldap, namespace: team-a, max_session: 2h}\n")
	if err != nil {
		t.Fatal(err)
	}
	v := c.VaultSites[0]
	if !v.Writable() || v.AuthMountOrDefault() != "corp-ldap" || v.Namespace != "team-a" || v.MaxSessionOrDefault() != 2*time.Hour {
		t.Errorf("%+v", v)
	}
}

// A production Vault is out of reach here, as a production database is: the label stops a slip of the pen, and the policy the account
// has in Vault is the boundary that holds.
func TestAVaultSiteMustSayItIsNotProduction(t *testing.T) {
	for name, env := range map[string]string{"none": "", "production": "production", "prod": "prod", "other": "qa"} {
		y := "vault_sites:\n  - {name: v, match_host: v.example, allowed_paths: [secret/data/x]"
		if env != "" {
			y += ", environment: " + env
		}
		y += "}\n"
		if _, err := parseDB(t, y); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, env := range []string{"dev", "test", "staging"} {
		if _, err := parseDB(t, "vault_sites:\n  - {name: v, match_host: v.example, environment: "+env+", allowed_paths: [secret/data/x]}\n"); err != nil {
			t.Errorf("%s: %v", env, err)
		}
	}
}

// What an agent may read is only what the owner listed, and a list is required: with none, nothing would be a policy.
func TestAVaultSiteNeedsAListOfPathsAndTheListIsHeldToRules(t *testing.T) {
	bad := map[string]string{
		"no list":             "[]",
		"star":                "[\"*\"]",
		"root":                "[\"/\"]",
		"empty entry":         "[\"\"]",
		"auth":                "[auth/token]",
		"auth bare":           "[auth]",
		"sys":                 "[sys/mounts]",
		"sys bare":            "[sys]",
		"identity":            "[identity/entity]",
		"cubbyhole":           "[cubbyhole/x]",
		"upper case auth":     "[Auth/ldap]",
		"leading slash":       "[/secret/data/x]",
		"v1 prefix":           "[v1/secret/data/x]",
		"dot dot":             "[secret/data/../../sys]",
		"empty segment":       "[secret//data]",
		"percent":             "[secret/data/%2e%2e]",
		"query":               "[secret/data/x?list=true]",
		"fragment":            "[secret/data/x#y]",
		"space":               "['secret/data/x y']",
		"control":             "[\"secret/data/x\\ty\"]",
		"backslash":           "['secret\\\\data']",
		"glob":                "[secret/data/*]",
		"question":            "[secret/data/a?]",
		"trailing slash":      "[secret/data/app/]",
		"too long":            "[" + strings.Repeat("a", 201) + "]",
		"duplicate":           "[secret/data/x, secret/data/x]",
		"dynamic by default":  "[aws/creds]",
		"database creds":      "[database/creds/app]",
		"pki issue":           "[pki/issue/role]",
		"transit":             "[transit/decrypt/key]",
		"ssh creds":           "[ssh/creds/role]",
		"token create under":  "[auth/token/create]",
		"sys health spelled":  "[sys/health]",
		"lookup-self spelled": "[auth/token/lookup-self]",
	}
	for name, list := range bad {
		y := "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: " + list + "}\n"
		if _, err := parseDB(t, y); err == nil {
			t.Errorf("%s: %s was accepted", name, list)
		}
	}
	many := make([]string, 0, 70)
	for i := 0; i < 70; i++ {
		many = append(many, "secret/data/a"+strings.Repeat("b", i%5)+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	if _, err := parseDB(t, "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: ["+strings.Join(many, ", ")+"]}\n"); err == nil {
		t.Error("70 paths were accepted: the list has a limit")
	}
	for _, ok := range []string{"[secret/data/app]", "[secret/data/app, secret/metadata/app]", "[kv/data/team-a/app_1.x]"} {
		if _, err := parseDB(t, "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: "+ok+"}\n"); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

// A dynamic secrets engine hands out a new credential on a GET, so it is never on by default, but the owner may name one on purpose.
func TestAnOwnerMayNameADynamicEngineOnPurposeWithTheFlag(t *testing.T) {
	y := "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: [database/creds/readonly], allow_dynamic_credentials: true}\n"
	if _, err := parseDB(t, y); err != nil {
		t.Fatalf("with the flag: %v", err)
	}
	y = "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: [database/creds/readonly]}\n"
	if _, err := parseDB(t, y); err == nil || !strings.Contains(err.Error(), "allow_dynamic_credentials") {
		t.Errorf("without it the error names the flag: %v", err)
	}
	// the flag does not lift the other refusals
	y = "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: [auth/token/create], allow_dynamic_credentials: true}\n"
	if _, err := parseDB(t, y); err == nil {
		t.Error("the flag opened auth/")
	}
}

func TestAVaultSiteThatIsMalformedIsRefused(t *testing.T) {
	ok := "environment: dev, allowed_paths: [secret/data/x]"
	for name, y := range map[string]string{
		"no name":              "vault_sites:\n  - {match_host: v.example, " + ok + "}\n",
		"bad name":             "vault_sites:\n  - {name: 'a b', match_host: v.example, " + ok + "}\n",
		"name too long":        "vault_sites:\n  - {name: " + strings.Repeat("a", 65) + ", match_host: v.example, " + ok + "}\n",
		"no match host":        "vault_sites:\n  - {name: v, " + ok + "}\n",
		"match host with url":  "vault_sites:\n  - {name: v, match_host: 'https://v.example', " + ok + "}\n",
		"match host with path": "vault_sites:\n  - {name: v, match_host: 'v.example/x', " + ok + "}\n",
		"match host with user": "vault_sites:\n  - {name: v, match_host: 'u@v.example', " + ok + "}\n",
		"duplicate name":       "vault_sites:\n  - {name: v, match_host: a.example, " + ok + "}\n  - {name: v, match_host: b.example, " + ok + "}\n",
		"mount with slash":     "vault_sites:\n  - {name: v, match_host: v.example, auth_mount: 'a/b', " + ok + "}\n",
		"mount with dots":      "vault_sites:\n  - {name: v, match_host: v.example, auth_mount: '..', " + ok + "}\n",
		"mount with query":     "vault_sites:\n  - {name: v, match_host: v.example, auth_mount: 'ldap?x', " + ok + "}\n",
		"mount with space":     "vault_sites:\n  - {name: v, match_host: v.example, auth_mount: 'l dap', " + ok + "}\n",
		"mount too long":       "vault_sites:\n  - {name: v, match_host: v.example, auth_mount: " + strings.Repeat("a", 65) + ", " + ok + "}\n",
		"namespace with ctrl":  "vault_sites:\n  - {name: v, match_host: v.example, namespace: \"a\\nb\", " + ok + "}\n",
		"namespace too long":   "vault_sites:\n  - {name: v, match_host: v.example, namespace: " + strings.Repeat("a", 129) + ", " + ok + "}\n",
		"session negative":     "vault_sites:\n  - {name: v, match_host: v.example, max_session: -1h, " + ok + "}\n",
		"session over hard":    "vault_sites:\n  - {name: v, match_host: v.example, max_session: 25h, " + ok + "}\n",
	} {
		if _, err := parseDB(t, y); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

// A token or a password is never in the file: a person types the password, and the token is made at login and kept in memory.
func TestAVaultSiteWithACredentialInTheFileIsRefusedWithoutEchoingIt(t *testing.T) {
	for _, key := range []string{"password", "pass", "token", "secret", "root_token", "x_vault_token", "bindpass", "url", "uri", "address"} {
		y := "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: [secret/data/x], " + key + ": hunter2-VERY-secret}\n"
		err := ParseStrict([]byte(y))
		if err == nil {
			t.Errorf("%s: a credential in the file was accepted", key)
			continue
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error repeats it: %v", key, err)
		}
	}
}

// The name of a Vault site is also the name of a driver, so it may not be one that is already a driver or another kind of site.
func TestAVaultSiteNameMayNotBeUsedByAnotherKindOfSite(t *testing.T) {
	ok := "environment: dev, allowed_paths: [secret/data/x]"
	for name, y := range map[string]string{
		"an oauth2 site":      "oauth2_sites:\n  - {name: v, match_host: a.example, idp: {type: gitlab, url: 'https://g.example'}}\nvault_sites:\n  - {name: v, match_host: v.example, " + ok + "}\n",
		"an oauth2 manual":    "oauth2_manual_sites:\n  - {name: v, idp: {host: accounts.example}}\nvault_sites:\n  - {name: v, match_host: v.example, " + ok + "}\n",
		"a generic site":      "sites:\n  - {name: v, match_host: a.example, steps: [{method: POST, path: /l}]}\nvault_sites:\n  - {name: v, match_host: v.example, " + ok + "}\n",
		"a built in driver":   "vault_sites:\n  - {name: archery, match_host: v.example, " + ok + "}\n",
		"the database driver": "vault_sites:\n  - {name: database, match_host: v.example, " + ok + "}\n",
	} {
		if _, err := parseDB(t, y); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The host a person types a password for has to satisfy security.allowed_hosts when that list is set: it is as explicit as a site.
func TestAVaultSiteHostIsHeldToAllowedHosts(t *testing.T) {
	y := "security:\n  allowed_hosts: [\"*.corp.example\"]\nvault_sites:\n  - {name: v, match_host: vault.other.example, environment: dev, allowed_paths: [secret/data/x]}\n"
	if _, err := parseDB(t, y); err == nil || !strings.Contains(err.Error(), "allowed_hosts") {
		t.Errorf("err = %v", err)
	}
	y = "security:\n  allowed_hosts: [\"*.corp.example\"]\nvault_sites:\n  - {name: v, match_host: vault.corp.example, environment: dev, allowed_paths: [secret/data/x]}\n"
	if _, err := parseDB(t, y); err != nil {
		t.Errorf("a host inside the list: %v", err)
	}
}

// A bare name of a dynamic engine is as much a refusal as a path under it: listing "database" would reach every role.
func TestABareDynamicEngineIsRefusedLikeAPathUnderIt(t *testing.T) {
	for _, p := range []string{"aws", "database", "ssh", "pki", "transit", "totp", "database/creds/ro", "aws/sts/role"} {
		y := "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: [" + p + "]}\n"
		if _, err := parseDB(t, y); err == nil || !strings.Contains(err.Error(), "allow_dynamic_credentials") {
			t.Errorf("%s: err = %v", p, err)
		}
	}
	// a KV mount is not a dynamic engine, and a mount whose name only starts like one is not either
	for _, p := range []string{"kv", "kv/data/x", "secret", "awsome/data/x", "databases/x", "sshd/x"} {
		y := "vault_sites:\n  - {name: v, match_host: v.example, environment: dev, allowed_paths: [" + p + "]}\n"
		if _, err := parseDB(t, y); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}
