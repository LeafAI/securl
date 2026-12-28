package daemonlog

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"
)

const (
	// maxSize is when a log is set aside, and keep is how many of those are kept: .1 is the newest.
	maxSize = 10 << 20
	keep    = 2
	// loggerQueue is how many lines wait for the system log. When it is full a line is left out there; the file has it.
	loggerQueue = 256
	// loggerRetry is how long the system log is left alone after it failed.
	loggerRetry = time.Minute
)

// Log is the daemon's log file: every line has the time, and a file that is full is set aside. With Copy the lines go to the
// system log too.
type Log struct {
	path string
	max  int64

	mu     sync.Mutex
	f      *os.File
	size   int64
	system chan []byte
	done   chan struct{}
}

// New opens the log at path.
func New(path string) (*Log, error) {
	l := &Log{path: path, max: maxSize}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Log) open() error {
	f, err := Open(l.path)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("reading the log %s: %w", l.path, err)
	}
	l.f, l.size = f, st.Size()
	return nil
}

// Write adds one message, which is what one call of a log function writes.
func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, os.ErrClosed
	}
	if l.size >= l.max {
		l.rotate()
	}
	line := append(time.Now().AppendFormat(nil, "2006-01-02T15:04:05.000Z07:00 "), p...)
	n, err := l.f.Write(line)
	l.size += int64(n)
	if l.system != nil {
		select {
		case l.system <- append([]byte(nil), p...):
		default:
		}
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// rotate sets the full file aside. When that fails the log goes on in the file it has.
func (l *Log) rotate() {
	aside := func(n int) string { return fmt.Sprintf("%s.%d", l.path, n) }
	for n := keep - 1; n > 0; n-- {
		os.Rename(aside(n), aside(n+1))
	}
	old := l.f
	if os.Rename(l.path, aside(1)) != nil || l.open() != nil {
		l.size = 0 // tried again after another maxSize, not on every line
		return
	}
	old.Close()
}

// Copy sends every line to the system log as well, through the program that command starts and that reads lines on its
// standard input. It is started when there is a line, and again after it ended.
func (l *Log) Copy(command func() *exec.Cmd) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.system, l.done = make(chan []byte, loggerQueue), make(chan struct{})
	go copyLines(l.system, l.done, command)
}

func copyLines(lines <-chan []byte, done chan<- struct{}, command func() *exec.Cmd) {
	defer close(done)
	var (
		cmd    *exec.Cmd
		in     io.WriteCloser
		failed time.Time
	)
	stop := func() {
		if cmd != nil {
			in.Close()
			cmd.Wait()
			cmd = nil
		}
	}
	defer stop()
	for line := range lines {
		if cmd == nil {
			if time.Since(failed) < loggerRetry {
				continue
			}
			c := command()
			w, err := c.StdinPipe()
			if err == nil {
				err = c.Start()
			}
			if err != nil {
				failed = time.Now()
				continue
			}
			cmd, in = c, w
		}
		if _, err := in.Write(line); err != nil {
			stop()
			failed = time.Now()
		}
	}
}

// Close closes the file and gives the system log a moment to take what is left.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return os.ErrClosed
	}
	if l.system != nil {
		close(l.system)
		select {
		case <-l.done:
		case <-time.After(2 * time.Second):
		}
		l.system = nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// SystemLogger is the program of macOS that writes its input to the unified log. The daemon is built without cgo, so it cannot
// call os_log, and the unified log does not keep what is sent to the old syslog socket.
func SystemLogger() *exec.Cmd {
	return exec.Command("/usr/bin/logger", "-t", "securl", "-p", "daemon.notice")
}
