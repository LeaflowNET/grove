//go:build linux

package peercred

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// PeerUID returns the effective UID of the peer connected to a Linux Unix domain socket via SO_PEERCRED.
func PeerUID(conn net.Conn) (uint32, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, fmt.Errorf("expected *net.UnixConn, got %T", conn)
	}
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("obtain raw unix socket conn: %w", err)
	}
	var (
		ucred   *unix.Ucred
		sockErr error
	)
	ctlErr := rawConn.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if ctlErr != nil {
		return 0, fmt.Errorf("rawconn control failed: %w", ctlErr)
	}
	if sockErr != nil {
		return 0, fmt.Errorf("SO_PEERCRED failed: %w", sockErr)
	}
	return ucred.Uid, nil
}
