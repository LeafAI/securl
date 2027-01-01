package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/LeafAI/securl/internal/sshagent"
	"github.com/LeafAI/securl/internal/sshkeys"
	"github.com/LeafAI/securl/internal/vault"
)

// lockedHint is added to the name of each key while the vault is locked. ssh prints that name when a signature is refused, and the
// protocol has no other way to give a reason.
const lockedHint = " [securl is locked, run: securl unlock]"

var errSSHLocked = errors.New("securl: the vault is locked")

// publicKeys are the public halves of the SSH keys, kept in a file beside the vault to be offered while it is locked. They are not
// secret, and nothing is signed on the word of this file.
type publicKeys struct {
	mu   sync.Mutex
	last []byte
}

type publicKey struct {
	Key     []byte `json:"key"`
	Comment string `json:"comment"`
}

func (s *Server) publicKeysFile() string { return filepath.Join(s.vault.Dir(), "ssh-public-keys.json") }

// Identities are the public keys the SSH agent offers. While the vault is locked they say so: an empty list would look as if the keys
// were gone.
func (s *Server) Identities() ([]sshagent.Identity, error) {
	switch s.vault.State() {
	case vault.NotInitialized:
		return nil, nil
	case vault.Locked:
		ids := s.keptPublicKeys()
		if len(ids) == 0 {
			return nil, errSSHLocked
		}
		return ids, nil
	}
	keys, err := sshkeys.List(s.vault)
	if err != nil {
		s.log("ssh agent: the keys cannot be read: %v", err)
		return nil, err
	}
	out := make([]sshagent.Identity, 0, len(keys))
	for _, k := range keys {
		comment := k.Comment
		if comment == "" {
			comment = k.Name
		}
		out = append(out, sshagent.Identity{Public: k.Public, Comment: comment})
	}
	s.keepPublicKeys(out)
	return out, nil
}

func (s *Server) keepPublicKeys(ids []sshagent.Identity) {
	list := make([]publicKey, 0, len(ids))
	for _, id := range ids {
		list = append(list, publicKey{id.Public.Marshal(), id.Comment})
	}
	b, err := json.Marshal(list)
	if err != nil {
		return
	}
	p := &s.publicKeys
	p.mu.Lock()
	defer p.mu.Unlock()
	if bytes.Equal(b, p.last) {
		return
	}
	file := s.publicKeysFile()
	if err = os.WriteFile(file+".tmp", b, 0o600); err == nil {
		err = os.Rename(file+".tmp", file)
	}
	if err != nil {
		s.log("ssh agent: the public keys cannot be kept for when the vault is locked: %v", err)
		return
	}
	p.last = b
}

func (s *Server) keptPublicKeys() []sshagent.Identity {
	b, err := os.ReadFile(s.publicKeysFile())
	if err != nil {
		return nil
	}
	var list []publicKey
	if err := json.Unmarshal(b, &list); err != nil {
		s.log("ssh agent: %s cannot be read: %v", s.publicKeysFile(), err)
		return nil
	}
	var out []sshagent.Identity
	for _, k := range list {
		if pub, err := ssh.ParsePublicKey(k.Key); err == nil {
			out = append(out, sshagent.Identity{Public: pub, Comment: k.Comment + lockedHint})
		}
	}
	return out
}
