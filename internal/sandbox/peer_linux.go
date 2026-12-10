//go:build linux

package sandbox

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerPID is the connecting process in this process's pid namespace.
func peerPID(conn net.Conn) int {
	uc, ok := conn.(*net.UnixConn)
	if !ok || uc == nil {
		return 0
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0
	}
	var cred *unix.Ucred
	var gerr error
	cerr := raw.Control(func(fd uintptr) {
		cred, gerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if cerr != nil || gerr != nil || cred == nil || cred.Pid <= 1 {
		return 0
	}
	return int(cred.Pid)
}

// pushConnOpen reports whether the peer of a push connection is still there.
// An idle open socket has nothing to read. A closed peer reads as EOF.
func pushConnOpen(conn net.Conn) bool {
	uc, ok := conn.(*net.UnixConn)
	if !ok || uc == nil {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	open := false
	cerr := raw.Read(func(fd uintptr) bool {
		var buf [1]byte
		n, _, rerr := unix.Recvfrom(int(fd), buf[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
		switch {
		case rerr == unix.EINTR:
			return false
		case rerr == unix.EAGAIN || rerr == unix.EWOULDBLOCK:
			open = true
		case rerr == nil:
			open = n > 0
		default:
			open = false
		}
		return true
	})
	return cerr == nil && open
}
