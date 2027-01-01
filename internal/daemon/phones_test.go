//go:build unix

package daemon

import (
	"net"
	"os"
	"os/user"
	"path/filepath"
	"testing"
	"time"
)

func TestThePhonesSocketIsForOneAccount(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	base, err := os.MkdirTemp("/tmp", "sp") // a socket path is short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "d")
	l, err := ListenPhones(dir, "connect", me.Username)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o711 {
		t.Error(st.Mode())
	}
	got := make(chan error, 1)
	accept := func() {
		c, err := l.Accept()
		if err == nil {
			c.Close()
		}
		got <- err
	}
	go accept()
	c, err := net.Dial("unix", filepath.Join(dir, "connect"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := <-got; err != nil {
		t.Error(err)
	}
	if _, err := ListenPhones(dir, "connect", me.Username); err == nil {
		t.Error("a socket in use was taken over")
	}

	l.(*only).uid++ // as if it were for another account
	go accept()
	d, err := net.Dial("unix", filepath.Join(dir, "connect"))
	if err != nil {
		t.Fatal(err)
	}
	d.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := d.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Errorf("another account was not turned away: %v", err)
	}
	l.Close()
	if err := <-got; err == nil {
		t.Error("another account got in")
	}

	if _, err := ListenPhones(dir, "connect", "no-such-account-here"); err == nil {
		t.Error("an account that does not exist")
	}
	os.WriteFile(filepath.Join(dir, "file"), nil, 0o600)
	if _, err := ListenPhones(dir, "file", me.Username); err == nil {
		t.Error("a file was replaced")
	}
	os.Symlink(dir, filepath.Join(base, "link"))
	if _, err := ListenPhones(filepath.Join(base, "link"), "connect", me.Username); err == nil {
		t.Error("a link was followed")
	}
	if os.Getuid() != 0 {
		if _, err := ListenPhones("/usr", "connect", me.Username); err == nil {
			t.Error("a directory of another user")
		}
	}
}
