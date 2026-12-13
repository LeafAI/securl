package vault

import (
	"errors"
	"testing"
)

func TestTransactionAbortAndCommit(t *testing.T) {
	v := NewWithCost(t.TempDir(), 1, 8, 1)
	if err := v.Init("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("a", []byte("original")); err != nil {
		t.Fatal(err)
	}
	aborted := errors.New("cancelled")
	var read, write []byte
	change := func(get func(string) []byte) (map[string][]byte, error) {
		read = get("a")
		if string(read) != "original" || get("b") != nil {
			t.Fatal("unexpected snapshot")
		}
		read[0] = 'X'
		write = []byte("replacement")
		return map[string][]byte{"a": nil, "b": write}, aborted
	}
	if err := v.Transaction(change); !errors.Is(err, aborted) {
		t.Fatal(err)
	}
	if read[0] != 0 || write[0] != 0 {
		t.Fatal("aborted buffers not wiped")
	}
	aborted = nil
	if err := v.Transaction(change); err != nil {
		t.Fatal(err)
	}
	if read[0] != 0 || write[0] != 0 {
		t.Fatal("committed buffers not wiped")
	}
	if _, err := v.GetCurrent("a"); !errors.Is(err, ErrNoEntry) {
		t.Fatal("old value survived")
	}
	if b, err := v.GetCurrent("b"); err != nil || string(b) != "replacement" {
		t.Fatal("write lost", err)
	}
}
