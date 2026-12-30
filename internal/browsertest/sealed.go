package browsertest

import (
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// RequireAES256GCM fails unless what the page sent is encrypted with AES-256 in GCM mode. How a message is encrypted stands in
// the clear in front of it, so no key is needed to read that.
func RequireAES256GCM(t testing.TB, armored string) {
	t.Helper()
	block, err := armor.Decode(strings.NewReader(armored))
	if err != nil {
		t.Errorf("not an OpenPGP message: %v", err)
		return
	}
	for r := packet.NewReader(block.Body); ; {
		p, err := r.Next()
		if err != nil {
			t.Errorf("no encrypted data found: %v", err)
			return
		}
		if d, ok := p.(*packet.SymmetricallyEncrypted); ok {
			if d.Version != 2 || d.Cipher != packet.CipherAES256 || d.Mode != packet.AEADModeGCM {
				t.Errorf("encrypted as version %d, cipher %d, mode %d; want version 2, AES-256 (%d), GCM (%d)",
					d.Version, d.Cipher, d.Mode, packet.CipherAES256, packet.AEADModeGCM)
			}
			return
		}
	}
}
