package sshagent

import (
	"bytes"
	"strings"

	"golang.org/x/crypto/ssh"
)

const sshsigMagic = "SSHSIG"

// Purpose says what a signature over data would be for, when the data shows it. The user name and the namespace come from
// whoever asked, so they are cut short and stripped to plain characters.
func Purpose(data []byte) (kind, detail string) {
	if rest, ok := bytes.CutPrefix(data, []byte(sshsigMagic)); ok {
		var sig struct {
			Namespace, Reserved, Hash string
			Digest                    []byte
		}
		if ssh.Unmarshal(rest, &sig) == nil {
			return "signature", plain(sig.Namespace)
		}
	}
	var auth struct {
		Session []byte
		Type    byte
		User    string
		Service string
		Method  string
		Rest    []byte `ssh:"rest"`
	}
	const userauthRequest = 50
	if ssh.Unmarshal(data, &auth) == nil && auth.Type == userauthRequest && auth.Service == "ssh-connection" && strings.HasPrefix(auth.Method, "publickey") {
		return "login", plain(auth.User)
	}
	return "unknown", ""
}

// Describe is Purpose in words.
func Describe(data []byte) string {
	switch kind, detail := Purpose(data); kind {
	case "login":
		return "an SSH login as user " + detail
	case "signature":
		return "a signature of the kind `" + detail + "` (ssh-keygen -Y; git uses `git`)"
	}
	return "data of an unknown kind"
}

func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("._-@+", r):
			return r
		}
		return '?'
	}, s)
	if len(s) > 48 {
		s = s[:48] + "..."
	}
	if s == "" {
		return "(none)"
	}
	return s
}
