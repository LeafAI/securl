//go:build unix

package daemon

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func answers(path string) bool {
	c, err := net.Dial("unix", path)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func kept(t *testing.T) (*Socket, string) {
	t.Helper()
	path := filepath.Join(shortDir(t), "d.sock")
	s, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	go func() {
		for {
			c, err := s.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return s, path
}

func TestASocketWhoseFileIsGoneOrDeadIsMadeAgain(t *testing.T) {
	was := keepEvery
	keepEvery = 20 * time.Millisecond
	t.Cleanup(func() { keepEvery = was })
	s, path := kept(t)
	for _, breakIt := range []func(){
		func() { os.Remove(path) },
		func() { os.RemoveAll(filepath.Dir(path)) },
		func() { // another program took the path and died, leaving its file
			os.Remove(path)
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			l.SetUnlinkOnClose(false)
			l.Close()
		},
	} {
		breakIt()
		deadline := time.Now().Add(10 * time.Second)
		for !answers(path) {
			if time.Now().After(deadline) {
				t.Fatalf("the socket was not made again: %v", s.Err())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%v %v", st, err)
		}
	}
	s.Close()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the file is left behind")
	}
}

func TestASocketAnotherProcessTookIsLeftAlone(t *testing.T) {
	s, path := kept(t)
	os.Remove(path)
	other, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	s.restore()
	if s.Err() == nil {
		t.Error("nothing says that the socket cannot be reached")
	}
	s.Close()
	if !answers(path) {
		t.Error("the socket of the other process was removed")
	}
}
