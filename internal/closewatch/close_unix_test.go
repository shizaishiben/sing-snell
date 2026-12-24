//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package closewatch

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestNotifyCloseTCPHalfCloseThenReset(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan *net.TCPConn, 1)
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr == nil {
			accepted <- c.(*net.TCPConn)
		}
	}()

	client, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	server := <-accepted
	defer server.Close()

	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := server.Read(one[:]); err != io.EOF {
		t.Fatalf("expected EOF after peer CloseWrite, got %v", err)
	}

	closed := make(chan struct{}, 1)
	stop := NotifyClose(&wrapperConn{Conn: server}, func() {
		select {
		case closed <- struct{}{}:
		default:
		}
	})
	if stop != nil {
		defer stop()
	}

	// Half-closed peer must NOT trigger close notification while still open for write.
	select {
	case <-closed:
		t.Fatal("NotifyClose fired prematurely on half-closed TCP connection")
	case <-time.After(150 * time.Millisecond):
	}

	// Resetting the client connection must trigger NotifyClose promptly on Unix.
	_ = client.SetLinger(0)
	_ = client.Close()

	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("NotifyClose did not fire after peer TCP reset")
	}
}
