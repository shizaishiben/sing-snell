//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !windows

package closewatch

import "syscall"

func notifySocketClose(conn syscall.Conn, callback func()) func() {
	return nil
}
