//go:build linux

package management

import (
	"net"
	"os"
	"syscall"
)

// peerUID returns the kernel-reported uid of the process on the other end of c.
func peerUID(c *net.UnixConn) (int, bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, false
	}
	uid, found := 0, false
	_ = raw.Control(func(fd uintptr) {
		if cred, errCred := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); errCred == nil {
			uid, found = int(cred.Uid), true
		}
	})
	return uid, found
}

// OwnedByCurrentUser reports whether info belongs to the running user.
func OwnedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
