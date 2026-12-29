package keyring

import (
	"bytes"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestPostQuantumKeysOfferNothingWeaker(t *testing.T) {
	p := NewMemoryPool(2, time.Hour)
	p.PostQuantum = true
	k, err := p.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(k.Entity.Subkeys); n != 1 || k.Entity.Subkeys[0].PublicKey.PubKeyAlgo != packet.PubKeyAlgoMlkem768X25519 {
		t.Fatalf("%d subkeys, the first of algorithm %v", n, k.Entity.Subkeys[0].PublicKey.PubKeyAlgo)
	}
	pub, err := k.PublicKeyBinary()
	if err != nil {
		t.Fatal(err)
	}
	to, err := openpgp.ReadKeyRing(bytes.NewReader(pub))
	if err != nil {
		t.Fatal(err)
	}
	var msg bytes.Buffer
	w, err := openpgp.Encrypt(&msg, to, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("hello"))
	w.Close()
	if got, err := k.Decrypt(msg.Bytes()); err != nil || string(got) != "hello" {
		t.Errorf("%q, %v", got, err)
	}
}
