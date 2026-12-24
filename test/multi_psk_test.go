package test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/internal/closewatch"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv5"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

type authenticatedEchoHandler struct {
	users chan int
}

func (h authenticatedEchoHandler) record(ctx context.Context) {
	user, loaded := auth.UserFromContext[int](ctx)
	if loaded {
		h.users <- user
	}
}

func (h authenticatedEchoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.record(ctx)
	localEchoHandler{}.NewConnectionEx(ctx, conn, source, destination, onClose)
}

func (h authenticatedEchoHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.record(ctx)
	localEchoHandler{}.NewPacketConnectionEx(ctx, conn, source, destination, onClose)
}

func TestV5MultiPSKLoopback(t *testing.T) {
	users, psks := testUsers(16)
	userPSK := psks[len(psks)-1]
	handler := authenticatedEchoHandler{users: make(chan int, 1)}
	service, err := snellv5.NewMultiService[int](snellv5.ServiceOptions{
		Handler:                 handler,
		MultiUserAuthentication: snell.MultiUserAuthenticationPSK,
	})
	require.NoError(t, err)
	require.NoError(t, service.UpdateUsers(users, psks))
	address := startLocalSnellService(t, service)
	client, err := snellv4.NewClient(snellv4.ClientOptions{PSK: userPSK})
	require.NoError(t, err)
	normalScenario{address: address, client: client}.HalfCloseEcho(t, "v5-multi-psk")
	require.Equal(t, len(users)-1, <-handler.users)
}

func TestV6MultiPSKLoopback(t *testing.T) {
	for name, mode := range map[string]snellv6.Mode{"default": snellv6.ModeDefault, "unshaped": snellv6.ModeUnshaped} {
		t.Run(name, func(t *testing.T) {
			users, psks := testUsers(16)
			userPSK := psks[len(psks)-1]
			handler := authenticatedEchoHandler{users: make(chan int, 1)}
			service, err := snellv6.NewMultiService[int](snellv6.ServerOptions{
				Mode:                    mode,
				Handler:                 handler,
				MultiUserAuthentication: snell.MultiUserAuthenticationPSK,
			})
			require.NoError(t, err)
			require.NoError(t, service.UpdateUsers(users, psks))
			address := startLocalSnellService(t, service)
			client, err := snellv6.NewClient(snellv6.ClientOptions{PSK: userPSK, Mode: mode})
			require.NoError(t, err)
			serverConn, err := net.Dial("tcp", address)
			require.NoError(t, err)
			proxyConn, err := client.DialConn(serverConn, M.ParseSocksaddrHostPort("127.0.0.1", 443))
			require.NoError(t, err)
			_, err = proxyConn.Write([]byte("hello"))
			require.NoError(t, err)
			require.NoError(t, N.CloseWrite(proxyConn))
			buffer := make([]byte, 5)
			_, err = proxyConn.Read(buffer)
			require.NoError(t, err)
			require.Equal(t, []byte("hello"), buffer)
			require.Equal(t, len(users)-1, <-handler.users)
		})
	}
}

func testUsers(count int) ([]int, [][]byte) {
	users := make([]int, count)
	psks := make([][]byte, count)
	for index := range count {
		users[index] = index
		psks[index] = []byte(fmt.Sprintf("user-%02d-password", index))
	}
	return users, psks
}

func TestV6MultiPSKRejectsUnsafeRaw(t *testing.T) {
	_, err := snellv6.NewMultiService[int](snellv6.ServerOptions{
		Mode:                    snellv6.ModeUnsafeRaw,
		Handler:                 localEchoHandler{},
		MultiUserAuthentication: snell.MultiUserAuthenticationPSK,
	})
	require.Error(t, err)
}

func TestV6ConcurrentUserUpdatesAndAuthentication(t *testing.T) {
	psk := []byte("concurrent-user-password")
	handler := authenticatedEchoHandler{users: make(chan int, 16)}
	service, err := snellv6.NewMultiService[int](snellv6.ServerOptions{
		Mode:                    snellv6.ModeUnshaped,
		Handler:                 handler,
		MultiUserAuthentication: snell.MultiUserAuthenticationPSK,
	})
	require.NoError(t, err)
	require.NoError(t, service.UpdateUsers([]int{0}, [][]byte{psk}))
	address := startLocalSnellService(t, service)
	client, err := snellv6.NewClient(snellv6.ClientOptions{PSK: psk, Mode: snellv6.ModeUnshaped})
	require.NoError(t, err)

	updateDone := make(chan error, 1)
	go func() {
		for index := range 1000 {
			if updateErr := service.UpdateUsers([]int{index & 1}, [][]byte{psk}); updateErr != nil {
				updateDone <- updateErr
				return
			}
		}
		updateDone <- nil
	}()
	for index := range 16 {
		normalScenario{address: address, client: client}.HalfCloseEcho(t, fmt.Sprintf("v6-concurrent-user-%d", index))
		require.Contains(t, []int{0, 1}, <-handler.users)
	}
	require.NoError(t, <-updateDone)
}

type countingDialer struct {
	dials atomic.Int32
}

func (d *countingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.dials.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

func (d *countingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, io.EOF
}

type watchSpyConn struct {
	net.Conn
	watchByte chan struct{}
}

func (c *watchSpyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if len(p) == 1 && n == 1 && err == nil {
		select {
		case c.watchByte <- struct{}{}:
		default:
		}
	}
	return n, err
}

func (c *watchSpyConn) Upstream() any {
	return c.Conn
}

func startLocalSnellServiceWithWatchSpy(t *testing.T, service snell.Service) (string, <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	watchByte := make(chan struct{}, 8)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				wrapped := &watchSpyConn{Conn: conn, watchByte: watchByte}
				if serveErr := service.NewConnection(context.Background(), wrapped, M.SocksaddrFromNet(conn.RemoteAddr()), nil); serveErr != nil {
					_ = conn.Close()
				}
			}(conn)
		}
	}()
	return listener.Addr().String(), watchByte
}

type authenticatedWatchEchoHandler struct {
	users   chan int
	errs    chan error
	gates   []chan struct{}
	counter atomic.Int32
}

func (h *authenticatedWatchEchoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	idx := int(h.counter.Add(1) - 1)
	go func() {
		var retErr error
		defer func() {
			_ = conn.Close()
			if onClose != nil {
				onClose(retErr)
			}
		}()
		if user, loaded := auth.UserFromContext[int](ctx); loaded {
			h.users <- user
		}
		data, err := io.ReadAll(conn)
		if err != nil {
			retErr = err
			h.errs <- err
			return
		}
		if _, ok := conn.(closewatch.CloseNotifier); !ok {
			retErr = errors.New("multi-PSK reuse connection does not implement closewatch.CloseNotifier")
			h.errs <- retErr
			return
		}
		if stop := closewatch.NotifyClose(conn, func() {}); stop != nil {
			defer stop()
		}
		if _, err = conn.Write(data); err != nil {
			retErr = err
			h.errs <- err
			return
		}
		if err = N.CloseWrite(conn); err != nil {
			retErr = err
			h.errs <- err
			return
		}
		if idx < len(h.gates) && h.gates[idx] != nil {
			<-h.gates[idx]
		}
	}()
}

func (*authenticatedWatchEchoHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func runMultiPSKReuseWatchRequests(
	t *testing.T,
	dial func(context.Context, M.Socksaddr) (net.Conn, error),
	dialer *countingDialer,
	handler *authenticatedWatchEchoHandler,
	watchByte <-chan struct{},
	expectedUser int,
	prefix string,
) {
	t.Helper()
	t.Cleanup(func() {
		for _, gate := range handler.gates {
			if gate != nil {
				select {
				case <-gate:
				default:
					close(gate)
				}
			}
		}
	})
	var activeConn net.Conn
	for i := range 3 {
		payload := fmt.Sprintf("%s-%d", prefix, i)
		var conn net.Conn
		if activeConn != nil {
			conn = activeConn
			activeConn = nil
		} else {
			var dialErr error
			conn, dialErr = dial(t.Context(), M.ParseSocksaddrHostPort("127.0.0.1", 443))
			require.NoError(t, dialErr)
			_, writeErr := conn.Write([]byte(payload))
			require.NoError(t, writeErr)
		}
		require.NoError(t, N.CloseWrite(conn))
		got, readErr := io.ReadAll(conn)
		require.NoError(t, readErr)
		require.Equal(t, payload, string(got))
		require.NoError(t, conn.Close())
		require.Equal(t, expectedUser, <-handler.users)

		if i < 2 {
			// Open and transmit the next request while the previous server handler still
			// holds its NotifyClose watch active on the shared reuse.Conn. Waiting for
			// watchByte guarantees the watch goroutine pre-reads the first byte of the
			// next request before the server loop reads it; bypassing reuse.Conn loses
			// that byte and deterministically fails the next request.
			nextPayload := fmt.Sprintf("%s-%d", prefix, i+1)
			nextConn, dialErr := dial(t.Context(), M.ParseSocksaddrHostPort("127.0.0.1", 443))
			require.NoError(t, dialErr)
			_, writeErr := nextConn.Write([]byte(nextPayload))
			require.NoError(t, writeErr)
			select {
			case <-watchByte:
			case <-time.After(5 * time.Second):
				t.Fatalf("server NotifyClose watch did not pre-read first byte of request %d", i+1)
			}
			close(handler.gates[i])
			activeConn = nextConn
		}
	}
	select {
	case err := <-handler.errs:
		require.NoError(t, err)
	default:
	}
	require.Equal(t, int32(1), dialer.dials.Load(), "expected all 3 PSK requests to share one TCP transport")
}

func TestV5MultiPSKReuseMultipleRequests(t *testing.T) {
	users, psks := testUsers(8)
	userPSK := psks[len(psks)-1]
	handler := &authenticatedWatchEchoHandler{
		users: make(chan int, 8),
		errs:  make(chan error, 8),
		gates: []chan struct{}{make(chan struct{}), make(chan struct{})},
	}
	service, err := snellv5.NewMultiService[int](snellv5.ServiceOptions{
		Handler:                 handler,
		MultiUserAuthentication: snell.MultiUserAuthenticationPSK,
	})
	require.NoError(t, err)
	require.NoError(t, service.UpdateUsers(users, psks))
	address, watchByte := startLocalSnellServiceWithWatchSpy(t, service)

	dialer := &countingDialer{}
	client, err := snellv4.NewClient(snellv4.ClientOptions{
		PSK:    userPSK,
		Reuse:  true,
		Dialer: dialer,
		Server: M.ParseSocksaddr(address),
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	client.SetKeepIdleConnections(true)

	runMultiPSKReuseWatchRequests(t, client.DialContext, dialer, handler, watchByte, len(users)-1, "v5-psk-reuse")
}

func TestV6MultiPSKReuseMultipleRequests(t *testing.T) {
	for name, mode := range map[string]snellv6.Mode{"default": snellv6.ModeDefault, "unshaped": snellv6.ModeUnshaped} {
		t.Run(name, func(t *testing.T) {
			users, psks := testUsers(8)
			userPSK := psks[len(psks)-1]
			handler := &authenticatedWatchEchoHandler{
				users: make(chan int, 8),
				errs:  make(chan error, 8),
				gates: []chan struct{}{make(chan struct{}), make(chan struct{})},
			}
			service, err := snellv6.NewMultiService[int](snellv6.ServerOptions{
				Mode:                    mode,
				Handler:                 handler,
				MultiUserAuthentication: snell.MultiUserAuthenticationPSK,
			})
			require.NoError(t, err)
			require.NoError(t, service.UpdateUsers(users, psks))
			address, watchByte := startLocalSnellServiceWithWatchSpy(t, service)

			dialer := &countingDialer{}
			client, err := snellv6.NewClient(snellv6.ClientOptions{
				PSK:    userPSK,
				Mode:   mode,
				Reuse:  true,
				Dialer: dialer,
				Server: M.ParseSocksaddr(address),
			})
			require.NoError(t, err)
			t.Cleanup(func() { client.Close() })
			client.SetKeepIdleConnections(true)

			runMultiPSKReuseWatchRequests(t, client.DialContext, dialer, handler, watchByte, len(users)-1, fmt.Sprintf("v6-psk-reuse-%s", name))
		})
	}
}

type connectionTypeHandler struct {
	types chan string
}

func (h connectionTypeHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.types <- fmt.Sprintf("%T", conn)
	_ = conn.Close()
}

func (connectionTypeHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func TestV4ClientCommandFollowsReuse(t *testing.T) {
	for _, reuseEnabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("reuse-%t", reuseEnabled), func(t *testing.T) {
			psk := []byte("test-password")
			handler := connectionTypeHandler{types: make(chan string, 1)}
			service, err := snellv5.NewService(snellv5.ServiceOptions{PSK: psk, Handler: handler})
			require.NoError(t, err)
			client, err := snellv4.NewClient(snellv4.ClientOptions{PSK: psk, Reuse: reuseEnabled})
			require.NoError(t, err)
			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()
			go func() {
				_ = service.NewConnection(context.Background(), serverRaw, M.ParseSocksaddr("127.0.0.1:10000"), nil)
			}()
			proxyConn, err := client.DialConn(clientRaw, M.ParseSocksaddr("example.com:443"))
			require.NoError(t, err)
			connectionType := <-handler.types
			if reuseEnabled {
				require.True(t, strings.Contains(connectionType, "serverReuseConn"), connectionType)
			} else {
				require.True(t, strings.HasSuffix(connectionType, ".serverConn"), connectionType)
			}
			_ = proxyConn.Close()
			_ = clientRaw.Close()
			_ = serverRaw.Close()
		})
	}
}

func TestV4CommandConnectEOFBeforeReplyIsUnexpected(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		// End the tunnel before any reply, as a server that dropped the request would.
		_ = conn.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, conn)
	}()
	client, err := snellv4.NewClient(snellv4.ClientOptions{PSK: []byte("test-password")})
	require.NoError(t, err)
	clientRaw, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer clientRaw.Close()
	proxyConn, err := client.DialConn(clientRaw, M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	defer proxyConn.Close()
	_, err = proxyConn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}
