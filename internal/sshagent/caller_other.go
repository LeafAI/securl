//go:build !darwin && !linux

package sshagent

import "net"

func callerOf(net.Conn) Caller { return Caller{} }
