//go:build darwin

package sshagent

import (
	"net"

	"golang.org/x/sys/unix"
)

func callerOf(c net.Conn) Caller {
	pid := 0
	control(c, func(fd int) { pid, _ = unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID) })
	if pid <= 0 {
		return Caller{}
	}
	name := ""
	if p, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil {
		name = plain(unix.ByteSliceToString(p.Proc.P_comm[:]))
	}
	return Caller{PID: pid, Program: name}
}
