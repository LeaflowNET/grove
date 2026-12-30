//go:build !linux

package peercred

import (
	"errors"
	"net"
	"os"
)

// PeerUID returns the current process UID on non-Linux hosts so unit tests can exercise UDS locally;
// Linux builds strictly enforce SO_PEERCRED.
func PeerUID(conn net.Conn) (uint32, error) {
	if _, ok := conn.(*net.UnixConn); !ok {
		return 0, errors.New("expected *net.UnixConn")
	}
	return uint32(os.Getuid()), nil
}
