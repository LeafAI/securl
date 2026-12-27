//go:build linux

package sshagent

import (
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func callerOf(c net.Conn) Caller {
	pid := 0
	control(c, func(fd int) {
		if cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			pid = int(cred.Pid)
		}
	})
	if pid <= 0 {
		return Caller{}
	}
	name := ""
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm"); err == nil {
		name = plain(strings.TrimSpace(string(b)))
	}
	return Caller{PID: pid, Program: name}
}
