//go:build !linux

package management

import (
	"net"
	"os"
)

// peerUID is only implemented on Linux; elsewhere the trusted socket never vouches.
func peerUID(*net.UnixConn) (int, bool) { return 0, false }

// OwnedByCurrentUser is only implemented on Linux.
func OwnedByCurrentUser(os.FileInfo) bool { return false }
