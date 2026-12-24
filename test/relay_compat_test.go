package test

import (
	"net"
	"sync"

	"github.com/sagernet/sing-snell/internal/closewatch"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

type testConnRelay struct {
	source      net.Conn
	destination net.Conn
	onClose     N.CloseHandlerFunc

	access     sync.Mutex
	halfClosed bool
	pending    int
	closed     bool
	stop       func()
	err        error
}

func newTestConnRelay(source, destination net.Conn, onClose N.CloseHandlerFunc) *testConnRelay {
	return &testConnRelay{
		source:      source,
		destination: destination,
		onClose:     onClose,
		pending:     2,
	}
}

func unwrapWriteCloser(conn net.Conn) (N.WriteCloser, bool) {
	writer, _ := N.UnwrapCountWriter(conn, nil)
	writeCloser, ok := N.UnwrapWriter(writer).(N.WriteCloser)
	return writeCloser, ok
}

func (r *testConnRelay) Finish(download bool, err error) error {
	defer r.done()
	if err != nil {
		r.Close(err)
		return err
	}
	source, destination := r.source, r.destination
	if download {
		source, destination = destination, source
	}
	writer, duplex := unwrapWriteCloser(destination)
	if !duplex {
		r.Close(nil)
		return nil
	}
	err = writer.CloseWrite()
	if err != nil {
		r.Close(err)
		return err
	}
	r.access.Lock()
	watch := !r.halfClosed && !r.closed
	r.halfClosed = true
	r.access.Unlock()
	if watch {
		r.watch(source)
	} else {
		r.Close(nil)
	}
	return nil
}

func (r *testConnRelay) watch(source net.Conn) {
	stop := closewatch.NotifyClose(source, func() { r.Close(nil) })
	if stop == nil {
		return
	}
	r.access.Lock()
	closed := r.closed
	if !closed {
		r.stop = stop
	}
	r.access.Unlock()
	if closed {
		stop()
	}
}

func (r *testConnRelay) Close(err error) {
	r.access.Lock()
	if r.closed {
		r.access.Unlock()
		return
	}
	r.closed = true
	r.pending++
	r.err = err
	stop := r.stop
	r.access.Unlock()
	if stop != nil {
		stop()
	}
	common.Close(r.source, r.destination)
	r.done()
}

func (r *testConnRelay) done() {
	r.access.Lock()
	r.pending--
	last := r.pending == 0
	r.access.Unlock()
	if last && r.onClose != nil {
		r.onClose(r.err)
	}
}
