package test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv5"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestReuseEOFPersistsAcrossReadMethods(t *testing.T) {
	t.Parallel()
	for _, protocol := range []struct {
		name string
		v5   bool
		mode snellv6.Mode
	}{
		{name: "v5", v5: true},
		{name: "v6-default", mode: snellv6.ModeDefault},
		{name: "v6-unshaped", mode: snellv6.ModeUnshaped},
		{name: "v6-unsafe-raw", mode: snellv6.ModeUnsafeRaw},
	} {
		for _, method := range []string{"Read", "ReadBuffer", "WaitReadBuffer"} {
			t.Run(protocol.name+"/"+method, func(t *testing.T) {
				t.Parallel()
				results := make(chan error, 1)
				handler := eofAfterSniffHandler{method: method, results: results}
				var service snell.Service
				var err error
				if protocol.v5 {
					service, err = snellv5.NewService(snellv5.ServiceOptions{PSK: []byte(testPSK), Handler: handler})
				} else {
					service, err = snellv6.NewService(snellv6.ServerOptions{PSK: []byte(testPSK), Mode: protocol.mode, Handler: handler})
				}
				require.NoError(t, err)
				var proxy countingTCPProxy
				proxy.Start(t, startLocalSnellService(t, service))
				var client reuseTCPClient
				if protocol.v5 {
					client, err = snellv4.NewClient(snellv4.ClientOptions{
						PSK: []byte(testPSK), Reuse: true, Dialer: N.SystemDialer, Server: M.ParseSocksaddr(proxy.address),
					})
				} else {
					client, err = snellv6.NewClient(snellv6.ClientOptions{
						PSK: []byte(testPSK), Mode: protocol.mode, Reuse: true, Dialer: N.SystemDialer, Server: M.ParseSocksaddr(proxy.address),
					})
				}
				require.NoError(t, err)
				defer client.Close()
				// Reuse the same transport after both an empty upload and an upload
				// with data. Each new logical connection must start with a fresh EOF state.
				for _, payload := range [][]byte{nil, bytes.Repeat([]byte("request"), 1024), nil} {
					conn, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:80"))
					require.NoError(t, err)
					t.Cleanup(func() { conn.Close() })
					require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
					if len(payload) > 0 {
						_, err = conn.Write(payload)
						require.NoError(t, err)
					}
					require.NoError(t, N.CloseWrite(conn))
					var response []byte
					for {
						chunk, readErr := readReuseChunk(conn, method)
						response = append(response, chunk...)
						if errors.Is(readErr, io.EOF) {
							break
						}
						require.NoError(t, readErr)
					}
					require.Equal(t, append([]byte("response:"), payload...), response)
					require.NoError(t, conn.SetReadDeadline(time.Now().Add(-time.Second)))
					for _, nextMethod := range []string{"Read", "ReadBuffer", "WaitReadBuffer"} {
						chunk, readErr := readReuseChunk(conn, nextMethod)
						require.Empty(t, chunk)
						require.ErrorIs(t, readErr, io.EOF, nextMethod)
					}
					require.NoError(t, conn.Close())
					select {
					case serverErr := <-results:
						require.NoError(t, serverErr)
					case <-time.After(5 * time.Second):
						t.Fatal("server handler did not finish")
					}
				}
				require.Equal(t, int32(1), proxy.count.Load(), "logical EOF must preserve transport reuse")
			})
		}
	}
}

type eofAfterSniffHandler struct {
	localEchoHandler
	method  string
	results chan<- error
}

func (h eofAfterSniffHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		var result error
		defer func() {
			result = errors.Join(result, conn.Close())
			if onClose != nil {
				onClose(result)
			}
			h.results <- result
		}()
		result = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if result != nil {
			return
		}
		// Model the EOF consumed during sniffing, before the relay starts reading.
		payload, err := io.ReadAll(conn)
		if err != nil {
			result = err
			return
		}
		// An expired deadline makes an accidental transport read fail immediately.
		result = conn.SetReadDeadline(time.Now().Add(-time.Second))
		if result != nil {
			return
		}
		chunk, err := readReuseChunk(conn, h.method)
		if !errors.Is(err, io.EOF) || len(chunk) != 0 {
			result = fmt.Errorf("read after sniff EOF: %d bytes, %v", len(chunk), err)
			return
		}
		result = conn.SetReadDeadline(time.Time{})
		if result != nil {
			return
		}
		_, result = conn.Write(append([]byte("response:"), payload...))
		if result != nil {
			return
		}
		// Finish the reply explicitly with CloseWrite before Close.
		result = N.CloseWrite(conn)
	}()
}

func readReuseChunk(conn net.Conn, method string) ([]byte, error) {
	switch method {
	case "Read":
		buffer := make([]byte, 2048)
		n, err := conn.Read(buffer)
		return buffer[:n], err
	case "ReadBuffer":
		buffer := buf.New()
		defer buffer.Release()
		err := conn.(N.ExtendedReader).ReadBuffer(buffer)
		return bytes.Clone(buffer.Bytes()), err
	case "WaitReadBuffer":
		waiter, ok := bufio.CreateReadWaiter(conn)
		if !ok {
			return nil, errors.New("missing read waiter")
		}
		waiter.InitializeReadWaiter(N.ReadWaitOptions{})
		buffer, err := waiter.WaitReadBuffer()
		if buffer == nil {
			return nil, err
		}
		defer buffer.Release()
		return bytes.Clone(buffer.Bytes()), err
	default:
		return nil, fmt.Errorf("unknown read method: %s", method)
	}
}

type relayEchoHandler struct {
	t           *testing.T
	backendAddr string
	errs        chan error
}

func (h *relayEchoHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		backend, err := net.Dial("tcp", h.backendAddr)
		if err != nil {
			_ = conn.Close()
			if onClose != nil {
				onClose(err)
			}
			h.errs <- err
			return
		}
		relay := bufio.NewConnRelay(conn, backend, onClose)
		go func() {
			_, copyErr := bufio.Copy(backend, conn)
			relay.Finish(false, copyErr)
		}()
		_, copyErr := bufio.Copy(conn, backend)
		relay.Finish(true, copyErr)
	}()
}

func (*relayEchoHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func startLoopbackHalfCloseEcho(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, readErr := io.ReadAll(conn)
				if readErr != nil {
					return
				}
				if _, writeErr := conn.Write(data); writeErr != nil {
					return
				}
				_ = N.CloseWrite(conn)
			}(conn)
		}
	}()
	return listener.Addr().String()
}

type readEnterSpyConn struct {
	net.Conn
	access      sync.Mutex
	onReadEnter chan struct{}
}

func (c *readEnterSpyConn) ArmReadEnter() <-chan struct{} {
	ch := make(chan struct{}, 1)
	c.access.Lock()
	c.onReadEnter = ch
	c.access.Unlock()
	return ch
}

func (c *readEnterSpyConn) Read(p []byte) (int, error) {
	c.access.Lock()
	ch := c.onReadEnter
	c.onReadEnter = nil
	c.access.Unlock()
	if ch != nil {
		ch <- struct{}{}
	}
	return c.Conn.Read(p)
}

func (c *readEnterSpyConn) Upstream() any {
	return c.Conn
}

type handoffSpyDialer struct {
	dials    atomic.Int32
	access   sync.Mutex
	lastConn *readEnterSpyConn
}

func (d *handoffSpyDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.dials.Add(1)
	conn, err := (&net.Dialer{}).DialContext(ctx, network, destination.String())
	if err != nil {
		return nil, err
	}
	spy := &readEnterSpyConn{Conn: conn}
	d.access.Lock()
	d.lastConn = spy
	d.access.Unlock()
	return spy, nil
}

func (d *handoffSpyDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, io.EOF
}

func (d *handoffSpyDialer) LastConn() *readEnterSpyConn {
	d.access.Lock()
	defer d.access.Unlock()
	return d.lastConn
}

type stagedHandoffHandler struct {
	allowPart2 chan struct{}
	counter    atomic.Int32
	errs       chan error
}

func (h *stagedHandoffHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	idx := h.counter.Add(1)
	go func() {
		var retErr error
		defer func() {
			_ = conn.Close()
			if onClose != nil {
				onClose(retErr)
			}
		}()
		data, err := io.ReadAll(conn)
		if err != nil {
			retErr = err
			h.errs <- err
			return
		}
		if idx == 1 {
			if _, err = conn.Write([]byte("part1")); err != nil {
				retErr = err
				h.errs <- err
				return
			}
			<-h.allowPart2
			if _, err = conn.Write([]byte("part2")); err != nil {
				retErr = err
				h.errs <- err
				return
			}
		} else {
			if _, err = conn.Write(data); err != nil {
				retErr = err
				h.errs <- err
				return
			}
		}
		if err = N.CloseWrite(conn); err != nil {
			retErr = err
			h.errs <- err
			return
		}
	}()
}

func (*stagedHandoffHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func TestReuseWatchHandoffAndObfsUpstream(t *testing.T) {
	psk := []byte("reuse-watch-handoff-psk")
	backendAddr := startLoopbackHalfCloseEcho(t)
	for _, tc := range []struct {
		name      string
		startSrv  func(t *testing.T, handler snell.Handler) string
		newClient func(t *testing.T, address string, dialer N.Dialer) (func(context.Context, M.Socksaddr) (net.Conn, error), func() error)
	}{
		{
			name: "v5-none",
			startSrv: func(t *testing.T, handler snell.Handler) string {
				service, err := snellv5.NewService(snellv5.ServiceOptions{PSK: psk, Handler: handler})
				require.NoError(t, err)
				return startLocalSnellService(t, service)
			},
			newClient: func(t *testing.T, address string, dialer N.Dialer) (func(context.Context, M.Socksaddr) (net.Conn, error), func() error) {
				client, err := snellv4.NewClient(snellv4.ClientOptions{
					PSK:    psk,
					Reuse:  true,
					Dialer: dialer,
					Server: M.ParseSocksaddr(address),
				})
				require.NoError(t, err)
				client.SetKeepIdleConnections(true)
				return client.DialContext, client.Close
			},
		},
		{
			name: "v5-http-obfs",
			startSrv: func(t *testing.T, handler snell.Handler) string {
				service, err := snellv5.NewService(snellv5.ServiceOptions{PSK: psk, ObfsMode: snell.ObfsModeHTTP, Handler: handler})
				require.NoError(t, err)
				return startLocalSnellService(t, service)
			},
			newClient: func(t *testing.T, address string, dialer N.Dialer) (func(context.Context, M.Socksaddr) (net.Conn, error), func() error) {
				client, err := snellv4.NewClient(snellv4.ClientOptions{
					PSK:      psk,
					ObfsMode: snell.ObfsModeHTTP,
					ObfsHost: "example.com",
					Reuse:    true,
					Dialer:   dialer,
					Server:   M.ParseSocksaddr(address),
				})
				require.NoError(t, err)
				client.SetKeepIdleConnections(true)
				return client.DialContext, client.Close
			},
		},
		{
			name: "v5-tls-obfs",
			startSrv: func(t *testing.T, handler snell.Handler) string {
				service, err := snellv5.NewService(snellv5.ServiceOptions{PSK: psk, ObfsMode: snell.ObfsModeTLS, Handler: handler})
				require.NoError(t, err)
				return startLocalSnellService(t, service)
			},
			newClient: func(t *testing.T, address string, dialer N.Dialer) (func(context.Context, M.Socksaddr) (net.Conn, error), func() error) {
				client, err := snellv4.NewClient(snellv4.ClientOptions{
					PSK:      psk,
					ObfsMode: snell.ObfsModeTLS,
					ObfsHost: "example.com",
					Reuse:    true,
					Dialer:   dialer,
					Server:   M.ParseSocksaddr(address),
				})
				require.NoError(t, err)
				client.SetKeepIdleConnections(true)
				return client.DialContext, client.Close
			},
		},
		{
			name: "v6-default",
			startSrv: func(t *testing.T, handler snell.Handler) string {
				service, err := snellv6.NewService(snellv6.ServerOptions{PSK: psk, Mode: snellv6.ModeDefault, Handler: handler})
				require.NoError(t, err)
				return startLocalSnellService(t, service)
			},
			newClient: func(t *testing.T, address string, dialer N.Dialer) (func(context.Context, M.Socksaddr) (net.Conn, error), func() error) {
				client, err := snellv6.NewClient(snellv6.ClientOptions{
					PSK:    psk,
					Mode:   snellv6.ModeDefault,
					Reuse:  true,
					Dialer: dialer,
					Server: M.ParseSocksaddr(address),
				})
				require.NoError(t, err)
				client.SetKeepIdleConnections(true)
				return client.DialContext, client.Close
			},
		},
		{
			name: "v6-unshaped",
			startSrv: func(t *testing.T, handler snell.Handler) string {
				service, err := snellv6.NewService(snellv6.ServerOptions{PSK: psk, Mode: snellv6.ModeUnshaped, Handler: handler})
				require.NoError(t, err)
				return startLocalSnellService(t, service)
			},
			newClient: func(t *testing.T, address string, dialer N.Dialer) (func(context.Context, M.Socksaddr) (net.Conn, error), func() error) {
				client, err := snellv6.NewClient(snellv6.ClientOptions{
					PSK:    psk,
					Mode:   snellv6.ModeUnshaped,
					Reuse:  true,
					Dialer: dialer,
					Server: M.ParseSocksaddr(address),
				})
				require.NoError(t, err)
				client.SetKeepIdleConnections(true)
				return client.DialContext, client.Close
			},
		},
	} {
		t.Run(tc.name+"/relay-watch", func(t *testing.T) {
			handler := &relayEchoHandler{t: t, backendAddr: backendAddr, errs: make(chan error, 8)}
			address := tc.startSrv(t, handler)
			dialer := &countingDialer{}
			dialTCP, closeClient := tc.newClient(t, address, dialer)
			t.Cleanup(func() { _ = closeClient() })

			methods := []string{"Read", "ReadBuffer", "WaitReadBuffer"}
			for i, method := range methods {
				payload := fmt.Sprintf("reuse-watch-%s-%d", tc.name, i)
				conn, err := dialTCP(t.Context(), M.ParseSocksaddrHostPort("127.0.0.1", 443))
				require.NoError(t, err)
				_, err = conn.Write([]byte(payload))
				require.NoError(t, err)
				require.NoError(t, N.CloseWrite(conn))

				var received bytes.Buffer
				for {
					chunk, readErr := readReuseChunk(conn, method)
					received.Write(chunk)
					if errors.Is(readErr, io.EOF) {
						break
					}
					require.NoError(t, readErr)
				}
				require.Equal(t, payload, received.String())
				// Confirm EOF stays sticky across subsequent reads on the same logical conn.
				extra, extraErr := readReuseChunk(conn, method)
				require.Empty(t, extra)
				require.ErrorIs(t, extraErr, io.EOF)
				require.NoError(t, conn.Close())
			}
			select {
			case err := <-handler.errs:
				require.NoError(t, err)
			default:
			}
			require.Equal(t, int32(1), dialer.dials.Load(), "expected all 3 requests to share one watched TCP transport")
		})

		t.Run(tc.name+"/active-read-handoff", func(t *testing.T) {
			allowPart2 := make(chan struct{})
			t.Cleanup(func() {
				select {
				case <-allowPart2:
				default:
					close(allowPart2)
				}
			})
			handler := &stagedHandoffHandler{allowPart2: allowPart2, errs: make(chan error, 8)}
			address := tc.startSrv(t, handler)
			dialer := &handoffSpyDialer{}
			dialTCP, closeClient := tc.newClient(t, address, dialer)
			t.Cleanup(func() { _ = closeClient() })

			conn1, err := dialTCP(t.Context(), M.ParseSocksaddrHostPort("127.0.0.1", 443))
			require.NoError(t, err)
			_, err = conn1.Write([]byte("handoff-req-1"))
			require.NoError(t, err)
			require.NoError(t, N.CloseWrite(conn1))

			part1 := make([]byte, 5)
			_, err = io.ReadFull(conn1, part1)
			require.NoError(t, err)
			require.Equal(t, "part1", string(part1))

			// Enter a blocking read on the underlying TCP transport so ReadState.Finish()
			// observes an active reader and delegates draining to ReadState.Handoff().
			spy := dialer.LastConn()
			require.NotNil(t, spy)
			readEntered := spy.ArmReadEnter()
			activeReadDone := make(chan struct{})
			go func() {
				defer close(activeReadDone)
				var scratch [16]byte
				_, _ = conn1.Read(scratch[:])
			}()
			select {
			case <-readEntered:
			case <-time.After(5 * time.Second):
				t.Fatal("active client read did not reach underlying transport")
			}

			// Close while read is active -> Finish() leaves read running, startDrain calls Handoff().
			require.NoError(t, conn1.Close())
			// Unblock server to send remaining bytes + EOF; active read's release() runs
			// s.drain synchronously before returning, returning the session to StateReady.
			close(allowPart2)
			select {
			case <-activeReadDone:
			case <-time.After(5 * time.Second):
				t.Fatal("active client read / handoff drain did not complete")
			}

			// Next request must reuse the same single TCP transport drained via Handoff.
			conn2, err := dialTCP(t.Context(), M.ParseSocksaddrHostPort("127.0.0.1", 443))
			require.NoError(t, err)
			_, err = conn2.Write([]byte("handoff-req-2"))
			require.NoError(t, err)
			require.NoError(t, N.CloseWrite(conn2))
			got, err := io.ReadAll(conn2)
			require.NoError(t, err)
			require.Equal(t, "handoff-req-2", string(got))
			require.NoError(t, conn2.Close())

			select {
			case err := <-handler.errs:
				require.NoError(t, err)
			default:
			}
			require.Equal(t, int32(1), dialer.dials.Load(), "expected handoff-drained transport to be reused on single TCP dial")
		})
	}
}
