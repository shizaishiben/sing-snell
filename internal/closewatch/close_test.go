package closewatch

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type stubCloseNotifierConn struct {
	net.Conn
	cb chan func()
}

func (c *stubCloseNotifierConn) NotifyClose(callback func()) {
	c.cb <- callback
}

type wrapperConn struct {
	net.Conn
}

func (c *wrapperConn) Upstream() any {
	return c.Conn
}

type simplexConn struct {
	net.Conn
}

type duplexConn struct {
	net.Conn
}

func (c *duplexConn) CloseWrite() error {
	return nil
}

func TestNotifyCloseDelegatesCloseNotifierThroughUpstream(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	inner := &stubCloseNotifierConn{Conn: a, cb: make(chan func(), 1)}
	wrapped := &wrapperConn{Conn: inner}

	var fired atomic.Bool
	stop := NotifyClose(wrapped, func() { fired.Store(true) })
	if stop != nil {
		t.Fatal("expected nil stop for CloseNotifier")
	}
	select {
	case cb := <-inner.cb:
		cb()
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for NotifyClose delegation")
	}
	if !fired.Load() {
		t.Fatal("expected callback to fire")
	}
}

func TestNotifyCloseNonSocketSimplexVsDuplex(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	var simplexFired atomic.Bool
	NotifyClose(&simplexConn{Conn: a}, func() { simplexFired.Store(true) })
	if !simplexFired.Load() {
		t.Fatal("expected non-duplex non-socket conn to notify immediately")
	}

	var duplexFired atomic.Bool
	NotifyClose(&duplexConn{Conn: a}, func() { duplexFired.Store(true) })
	if duplexFired.Load() {
		t.Fatal("expected duplex non-socket conn not to notify immediately")
	}
}
