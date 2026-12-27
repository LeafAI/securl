package sshkeys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/LeafAI/securl/internal/approval"
	"github.com/LeafAI/securl/internal/vault"
)

func open(t *testing.T) *vault.Vault {
	t.Helper()
	v := vault.NewWithCost(t.TempDir(), 1, 8, 1)
	if err := v.Init("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAKeyOfEitherTypeSignsAndComesBackFromAnExport(t *testing.T) {
	v := open(t)
	for _, keyType := range []string{"ed25519", "mldsa44-ed25519"} {
		k, err := Generate(v, "k-"+keyType, keyType, "me@host")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(k.Type, keyType) || k.Policy != Ask || k.Approved || !strings.HasSuffix(k.AuthorizedKey(), " me@host") {
			t.Fatalf("%+v", k)
		}
		sig, err := Sign(v, k.Name, k.Fingerprint, []byte("data"))
		if err != nil || k.Public.Verify([]byte("data"), sig) != nil {
			t.Fatalf("%s does not sign: %v", keyType, err)
		}
		for _, passphrase := range [][]byte{nil, []byte("a passphrase for the file")} {
			file, _, err := Export(v, k.Name, passphrase)
			if err != nil {
				t.Fatal(err)
			}
			name := fmt.Sprintf("%s-again-%d", k.Name, len(passphrase))
			if passphrase != nil {
				if _, err := Import(v, name, "", file, nil); !errors.Is(err, ErrNeedsPassphrase) {
					t.Fatalf("an encrypted export opens without its passphrase: %v", err)
				}
				if _, err := Import(v, name, "", file, []byte("wrong")); !errors.Is(err, ErrWrongPassphrase) {
					t.Fatalf("%v", err)
				}
			}
			back, err := Import(v, name, "", file, passphrase)
			if err != nil || back.Fingerprint != k.Fingerprint {
				t.Fatalf("export then import changes the key: %v", err)
			}
		}
	}
}

func TestOnlyTheTwoTypesAreKept(t *testing.T) {
	v := open(t)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, private := range map[string]any{"rsa": rsaKey, "ecdsa": ecKey} {
		block, err := ssh.MarshalPrivateKey(private, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Import(v, name, "", pem.EncodeToMemory(block), nil); !errors.Is(err, ErrType) {
			t.Errorf("%s was imported: %v", name, err)
		}
	}
	if _, err := Generate(v, "x", "rsa", ""); !errors.Is(err, ErrType) {
		t.Error(err)
	}
	if _, err := Import(v, "junk", "", []byte("not a key"), nil); err == nil {
		t.Error("junk was imported")
	}
}

func TestNamesAreNotOverwrittenAndNotFree(t *testing.T) {
	v := open(t)
	if _, err := Generate(v, "a", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(v, "a", "", ""); !errors.Is(err, ErrExists) {
		t.Errorf("a key was replaced: %v", err)
	}
	for _, bad := range []string{"", "../x", "a b", "-a", strings.Repeat("a", 65)} {
		if _, err := Generate(v, bad, "", ""); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if err := Delete(v, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := Get(v, "a"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

func TestAnApprovalBelongsToTheRunningPeriodAndToOnePolicyAndKey(t *testing.T) {
	v := open(t)
	a, _ := Generate(v, "a", "", "")
	b, _ := Generate(v, "b", "", "")
	now := time.Now()
	first, err := Approve(v, "a", a.Fingerprint, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Approve(v, "b", b.Fingerprint, now.Add(time.Minute), 24*time.Hour)
	if err != nil || second.ID != first.ID || !second.End.Equal(first.End) {
		t.Fatalf("two keys do not expire together: %v", err)
	}
	if got, _ := Get(v, "a"); !got.Approved {
		t.Error("an approved key is not shown as approved")
	}
	if _, err := Approve(v, "a", b.Fingerprint, now, time.Hour); !errors.Is(err, ErrChanged) {
		t.Errorf("another key was approved: %v", err)
	}
	if err := SetPolicy(v, "a", AlwaysAsk); err != nil {
		t.Fatal(err)
	}
	if err := SetPolicy(v, "a", Ask); err != nil {
		t.Fatal(err)
	}
	if got, _ := Get(v, "a"); got.Approved {
		t.Error("an approval survived a change of policy")
	}
	if err := approval.End(v, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, _ := Get(v, "b"); got.Approved {
		t.Error("a key is approved after the approvals ended")
	}
}

// `securl ssh` runs in its own process while the daemon holds the vault open.
func TestAChangeByAnotherProcessIsSeenAtOnce(t *testing.T) {
	daemon := open(t)
	if keys, err := List(daemon); err != nil || len(keys) != 0 {
		t.Fatal(keys, err)
	}
	command := vault.NewWithCost(daemon.Dir(), 1, 8, 1)
	if err := command.Unlock("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	k, err := Generate(command, "new", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if keys, err := List(daemon); err != nil || len(keys) != 1 {
		t.Fatalf("the daemon does not see the new key: %v %v", keys, err)
	}
	if err := Delete(command, "new"); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(daemon, "new", k.Fingerprint, []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted key still signs: %v", err)
	}
	if keys, _ := List(daemon); len(keys) != 0 {
		t.Error("a deleted key is still listed")
	}
}
