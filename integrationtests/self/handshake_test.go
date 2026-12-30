package self_test

import (
	"context"
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/qerr"
	"github.com/quic-go/quic-go/internal/qtls"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/testutils/events"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tokenStore struct {
	store quic.TokenStore
	gets  chan<- string
	puts  chan<- string
}

var _ quic.TokenStore = &tokenStore{}

func newTokenStore(gets, puts chan<- string) quic.TokenStore {
	return &tokenStore{
		store: quic.NewLRUTokenStore(10, 4),
		gets:  gets,
		puts:  puts,
	}
}

func (c *tokenStore) Put(key string, token *quic.ClientToken) {
	c.puts <- key
	c.store.Put(key, token)
}

func (c *tokenStore) Pop(key string) *quic.ClientToken {
	c.gets <- key
	return c.store.Pop(key)
}

func TestHandshakeAddrResolutionHelpers(t *testing.T) {
	server, err := quic.ListenAddr("localhost:0", getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := quic.DialAddr(
		ctx,
		fmt.Sprintf("localhost:%d", server.Addr().(*net.UDPAddr).Port),
		getTLSClientConfig(),
		getQuicConfig(nil),
	)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	serverConn, err := server.Accept(ctx)
	require.NoError(t, err)
	defer serverConn.CloseWithError(0, "")

	// ListenAddr's socket is closed once the listener is closed
	// and the connection's closed entries have expired.
	addr := server.Addr().(*net.UDPAddr)
	require.NoError(t, server.Close())
	require.NoError(t, serverConn.CloseWithError(0, ""))
	require.Eventually(t, func() bool {
		c, err := net.ListenUDP("udp", addr)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, time.Second, 10*time.Millisecond)
}

func TestHandshake(t *testing.T) {
	for _, tt := range []struct {
		name string
		conf *tls.Config
	}{
		{"short cert chain", getTLSConfig()},
		{"long cert chain", getTLSConfigWithLongCertChain()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, err := quic.Listen(newUDPConnLocalhost(t), tt.conf, getQuicConfig(nil))
			require.NoError(t, err)
			defer server.Close()

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			conn, err := quic.Dial(ctx, newUDPConnLocalhost(t), server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
			require.NoError(t, err)
			defer conn.CloseWithError(0, "")

			serverConn, err := server.Accept(ctx)
			require.NoError(t, err)
			defer serverConn.CloseWithError(0, "")
		})
	}
}

func TestHandshakeConnectionStates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 10 * time.Millisecond
		clientPacketConn, serverPacketConn, close := newSimnetLink(t, rtt)
		defer close(t)

		var clientEvents, serverEvents events.Recorder
		tlsConf := getTLSConfig()
		tlsConf.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			assert.Equal(t,
				[]qlogwriter.Event{qlog.ConnectionStateUpdated{State: qlog.ConnectionStateAttempted}},
				serverEvents.Events(qlog.ConnectionStateUpdated{}),
			)
			return nil, nil
		}
		server, err := quic.Listen(serverPacketConn, tlsConf, getQuicConfig(&quic.Config{Tracer: newTracer(&serverEvents)}))
		require.NoError(t, err)
		defer server.Close()

		conn, err := quic.Dial(
			context.Background(),
			clientPacketConn,
			serverPacketConn.LocalAddr(),
			getTLSClientConfig(),
			getQuicConfig(&quic.Config{Tracer: newTracer(&clientEvents)}),
		)
		require.NoError(t, err)
		serverConn, err := server.Accept(context.Background())
		require.NoError(t, err)

		// The server sends the HANDSHAKE_DONE frame before the stream data.
		str, err := serverConn.OpenUniStream()
		require.NoError(t, err)
		require.NoError(t, str.Close())
		_, err = conn.AcceptUniStream(context.Background())
		require.NoError(t, err)
		require.NoError(t, conn.CloseWithError(0, ""))
		<-serverConn.Context().Done()

		states := []qlogwriter.Event{
			qlog.ConnectionStateUpdated{State: qlog.ConnectionStateAttempted},
			qlog.ConnectionStateUpdated{State: qlog.ConnectionStateHandshakeStarted},
			qlog.ConnectionStateUpdated{State: qlog.ConnectionStateHandshakeComplete},
			qlog.ConnectionStateUpdated{State: qlog.ConnectionStateHandshakeConfirmed},
			qlog.ConnectionStateUpdated{State: qlog.ConnectionStateClosed},
		}
		require.Equal(t, states, clientEvents.Events(qlog.ConnectionStateUpdated{}))
		require.Equal(t, states, serverEvents.Events(qlog.ConnectionStateUpdated{}))
	})
}

func TestHandshakeServerMismatch(t *testing.T) {
	server, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer server.Close()

	conf := getTLSClientConfig()
	conf.ServerName = "foo.bar"
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = quic.Dial(ctx, newUDPConnLocalhost(t), server.Addr(), conf, getQuicConfig(nil))
	require.Error(t, err)
	transportErr, ok := errors.AsType[*quic.TransportError](err)
	require.True(t, ok)
	require.True(t, transportErr.ErrorCode.IsCryptoError())
	require.ErrorContains(t, transportErr, "x509: certificate is valid for localhost, not foo.bar")
	_, ok = errors.AsType[*tls.CertificateVerificationError](transportErr)
	require.True(t, ok)
}

func TestHandshakeCipherSuites(t *testing.T) {
	for _, suiteID := range []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
	} {
		t.Run(tls.CipherSuiteName(suiteID), func(t *testing.T) {
			if fips140.Enabled() && suiteID == tls.TLS_CHACHA20_POLY1305_SHA256 {
				t.Skip("ChaCha20-Poly1305 is not allowed in FIPS 140-3 mode")
			}

			reset := qtls.SetCipherSuite(suiteID)
			defer reset()

			ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
			require.NoError(t, err)
			defer ln.Close()

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			conn, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(nil))
			require.NoError(t, err)
			defer conn.CloseWithError(0, "")

			serverConn, err := ln.Accept(context.Background())
			require.NoError(t, err)
			defer serverConn.CloseWithError(0, "")
			serverStr, err := serverConn.OpenStream()
			require.NoError(t, err)
			errChan := make(chan error, 1)
			go func() {
				defer serverStr.Close()
				_, err = serverStr.Write(PRData)
				errChan <- err
			}()
			require.NoError(t, <-errChan)

			str, err := conn.AcceptStream(context.Background())
			require.NoError(t, err)
			data, err := io.ReadAll(str)
			require.NoError(t, err)
			require.Equal(t, PRData, data)
			require.Equal(t, suiteID, conn.ConnectionState().TLS.CipherSuite)
		})
	}
}

func TestTLSGetConfigForClientError(t *testing.T) {
	t.Run("local error", func(t *testing.T) {
		testTLSGetConfigForClientError(t, errors.New("nope"))
	})
	t.Run("error from another QUIC connection", func(t *testing.T) {
		testTLSGetConfigForClientError(t, fmt.Errorf("nope: %w", &quic.ApplicationError{Remote: true}))
	})
}

func testTLSGetConfigForClientError(t *testing.T, callbackErr error) {
	tr := &quic.Transport{Conn: newUDPConnLocalhost(t)}
	addTracer(tr)
	defer tr.Close()

	tlsConf := &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			return nil, callbackErr
		},
	}
	ln, err := tr.Listen(tlsConf, getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(nil))
	var transportErr *quic.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.True(t, transportErr.ErrorCode.IsCryptoError())
}

func TestTLSWrapSessionError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, 10*time.Millisecond)
		defer closeFn(t)

		tlsConf := getTLSConfig()
		tlsConf.WrapSession = func(tls.ConnectionState, *tls.SessionState) ([]byte, error) {
			return nil, errors.New("nope")
		}
		ln, err := quic.Listen(serverPacketConn, tlsConf, getQuicConfig(nil))
		require.NoError(t, err)
		defer ln.Close()

		conn, err := quic.Dial(context.Background(), clientPacketConn, ln.Addr(), getTLSClientConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		<-conn.Context().Done()
		transportErr, ok := errors.AsType[*quic.TransportError](context.Cause(conn.Context()))
		require.True(t, ok)
		require.True(t, transportErr.Remote)
		require.True(t, transportErr.ErrorCode.IsCryptoError())
		require.Empty(t, transportErr.ErrorMessage) // the error returned by WrapSession must not be sent to the client
	})
}

// Since we're not operating on a net.Conn, we need to jump through some hoops to set the addresses on the tls.ClientHelloInfo.
// Use a recursive setup to test that this works under all conditions.
func TestTLSConfigGetConfigForClientAddresses(t *testing.T) {
	var local, remote net.Addr
	var local2, remote2 net.Addr
	done := make(chan struct{})
	tlsConf := &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			local = info.Conn.LocalAddr()
			remote = info.Conn.RemoteAddr()
			conf := getTLSConfig()
			conf.GetCertificate = func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
				defer close(done)
				local2 = info.Conn.LocalAddr()
				remote2 = info.Conn.RemoteAddr()
				return &conf.Certificates[0], nil
			}
			return conf, nil
		},
	}
	server, err := quic.Listen(newUDPConnLocalhost(t), tlsConf, getQuicConfig(nil))
	require.NoError(t, err)
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, newUDPConnLocalhost(t), server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for GetCertificate callback")
	}

	require.Equal(t, server.Addr(), local)
	require.Equal(t, conn.LocalAddr().(*net.UDPAddr).Port, remote.(*net.UDPAddr).Port)
	require.Equal(t, local, local2)
	require.Equal(t, remote, remote2)
}

func TestHandshakeFailsWithoutClientCert(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, 10*time.Millisecond)
		defer closeFn(t)

		tlsConf := getTLSConfig()
		tlsConf.ClientAuth = tls.RequireAndVerifyClientCert

		server, err := quic.Listen(serverPacketConn, tlsConf, getQuicConfig(nil))
		require.NoError(t, err)
		defer server.Close()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		// The client completes the handshake one RTT before the server's CONNECTION_CLOSE arrives.
		conn, err := quic.Dial(ctx, clientPacketConn, server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
		require.NoError(t, err)

		_, err = conn.AcceptStream(context.Background())
		var transportErr *quic.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.True(t, transportErr.ErrorCode.IsCryptoError())
		require.Condition(t, func() bool {
			errStr := transportErr.Error()
			return strings.Contains(errStr, "tls: certificate required") ||
				strings.Contains(errStr, "tls: bad certificate")
		})
	})
}

func TestClosedConnectionsInAcceptQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, 0)
		defer closeFn(t)

		dialer := &quic.Transport{Conn: clientPacketConn}
		defer dialer.Close()

		server, err := quic.Listen(serverPacketConn, getTLSConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		defer server.Close()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		// Create first connection
		conn1, err := dialer.Dial(ctx, server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		conn2, err := dialer.Dial(ctx, server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		defer conn2.CloseWithError(0, "")
		// close the first connection
		const appErrCode quic.ApplicationErrorCode = 12345
		require.NoError(t, conn1.CloseWithError(appErrCode, ""))

		synctest.Wait() // wait for connections to be queued and closed

		// accept all connections, and find the closed one
		var closedConn *quic.Conn
		for range 2 {
			conn, err := server.Accept(ctx)
			require.NoError(t, err)
			if conn.Context().Err() != nil {
				require.Nil(t, closedConn, "only expected a single closed connection")
				closedConn = conn
			}
		}
		require.NotNil(t, closedConn, "expected one closed connection")

		_, err = closedConn.AcceptStream(context.Background())
		var appErr *quic.ApplicationError
		require.ErrorAs(t, err, &appErr)
		require.Equal(t, appErrCode, appErr.ErrorCode)
	})
}

func TestServerAcceptQueueOverflow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, 0)
		defer closeFn(t)

		tr := &quic.Transport{Conn: serverPacketConn}
		defer tr.Close()
		server, err := tr.Listen(getTLSConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		defer server.Close()

		dialer := &quic.Transport{Conn: clientPacketConn}
		defer dialer.Close()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		// fill up the accept queue
		for range protocol.MaxAcceptQueueSize {
			conn, err := dialer.Dial(ctx, server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
			require.NoError(t, err)
			defer conn.CloseWithError(0, "")
		}
		synctest.Wait() // wait for connections to be queued

		// next connection should be rejected
		conn, err := dialer.Dial(ctx, server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		_, err = conn.AcceptStream(ctx)
		var transportErr *quic.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, quic.ConnectionRefused, transportErr.ErrorCode)

		// accept one connection to free up a spot
		_, err = server.Accept(ctx)
		require.NoError(t, err)

		// should be able to dial again
		conn2, err := dialer.Dial(ctx, server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		defer conn2.CloseWithError(0, "")
		synctest.Wait()

		// but next connection should be rejected again
		conn3, err := dialer.Dial(ctx, server.Addr(), getTLSClientConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		_, err = conn3.AcceptStream(ctx)
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, quic.ConnectionRefused, transportErr.ErrorCode)
	})
}

func TestHandshakeCloseListener(t *testing.T) {
	t.Run("using Transport.Listen", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork(t)
			testHandshakeCloseListener(t, n, func(tlsConf *tls.Config) *quic.Listener {
				tr := &quic.Transport{Conn: n.NewConn()}
				addTracer(tr)
				t.Cleanup(func() { tr.Close() })

				ln, err := tr.Listen(tlsConf, getQuicConfig(nil))
				require.NoError(t, err)
				return ln
			})
		})
	})

	t.Run("using Listen", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork(t)
			conn := n.NewConn()
			testHandshakeCloseListener(t, n, func(tlsConf *tls.Config) *quic.Listener {
				ln, err := quic.Listen(conn, tlsConf, getQuicConfig(nil))
				require.NoError(t, err)
				return ln
			})

			// make sure that the Transport doesn't close the underlying connection
			require.Never(t, func() bool {
				_, err := conn.WriteTo([]byte("test"), conn.LocalAddr())
				return err != nil
			}, time.Second, 50*time.Millisecond)
		})
	})
}

func testHandshakeCloseListener(t *testing.T, n *testNetwork, createListener func(*tls.Config) *quic.Listener) {
	connQueued := make(chan struct{})
	var sawFirst atomic.Bool
	tlsConf := &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			isFirst := sawFirst.CompareAndSwap(false, true)
			if isFirst {
			} else {
				// Sleep for a bit.
				// This allows the server to close the connection before the handshake completes.
				close(connQueued)
				time.Sleep(scaleDuration(10 * time.Millisecond))
			}
			return getTLSConfig(), nil
		},
	}

	ln := createListener(tlsConf)

	// dial the first connection
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, n.NewConn(), ln.Addr(), getTLSClientConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	sconn, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer sconn.CloseWithError(0, "")

	errChan := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := quic.Dial(ctx, n.NewConn(), ln.Addr(), getTLSClientConfig(), getQuicConfig(nil))
		errChan <- err
	}()

	select {
	case <-connQueued:
	case <-time.After(scaleDuration(10 * time.Millisecond)):
		t.Fatal("timeout waiting for connection queued")
	}

	require.NoError(t, ln.Close())

	select {
	case err := <-errChan:
		var transportErr *quic.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, quic.ConnectionRefused, transportErr.ErrorCode)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for handshaking connection to be rejected")
	}

	// the first connection should not be closed
	select {
	case <-conn.Context().Done():
		t.Fatal("connection was closed")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}
}

func TestALPN(t *testing.T) {
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	acceptChan := make(chan *quic.Conn, 2)
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			acceptChan <- conn
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), nil)
	require.NoError(t, err)
	cs := conn.ConnectionState()
	require.Equal(t, alpn, cs.TLS.NegotiatedProtocol)

	select {
	case c := <-acceptChan:
		require.Equal(t, alpn, c.ConnectionState().TLS.NegotiatedProtocol)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for server connection")
	}
	require.NoError(t, conn.CloseWithError(0, ""))

	// now try with a different ALPN
	tlsConf := getTLSClientConfig()
	tlsConf.NextProtos = []string{"foobar"}
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), tlsConf, nil)
	var transportErr *quic.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.True(t, transportErr.ErrorCode.IsCryptoError())
	require.ErrorContains(t, transportErr, "no application protocol")
}

func TestTokensFromNewTokenFrames(t *testing.T) {
	t.Run("MaxTokenAge: 1 hour", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) { testTokensFromNewTokenFrames(t, newTestNetwork(t), time.Hour, true) })
	})
	// If unset, the default value is 24h.
	t.Run("MaxTokenAge: default", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) { testTokensFromNewTokenFrames(t, newTestNetwork(t), 0, true) })
	})
	t.Run("MaxTokenAge: very short", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) { testTokensFromNewTokenFrames(t, newTestNetwork(t), time.Microsecond, false) })
	})
}

func testTokensFromNewTokenFrames(t *testing.T, n *testNetwork, maxTokenAge time.Duration, expectTokenUsed bool) {
	addrVerifiedChan := make(chan bool, 2)
	quicConf := getQuicConfig(nil)
	quicConf.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		addrVerifiedChan <- info.AddrVerified
		return quicConf, nil
	}
	tr := &quic.Transport{Conn: n.NewConn(), MaxTokenAge: maxTokenAge}
	addTracer(tr)
	defer tr.Close()
	server, err := tr.Listen(getTLSConfig(), quicConf)
	require.NoError(t, err)
	defer server.Close()

	// dial the first connection and receive the token
	acceptChan := make(chan error, 2)
	go func() {
		_, err := server.Accept(context.Background())
		acceptChan <- err
		_, err = server.Accept(context.Background())
		acceptChan <- err
	}()

	gets := make(chan string, 2)
	puts := make(chan string, 2)
	ts := newTokenStore(gets, puts)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, n.NewConn(), server.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{TokenStore: ts}))
	require.NoError(t, err)

	// verify token store was used
	select {
	case <-gets:
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for token store get")
	}
	select {
	case <-puts:
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for token store put")
	}
	select {
	case addrVerified := <-addrVerifiedChan:
		require.False(t, addrVerified)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for addr verified")
	}
	select {
	case <-acceptChan:
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for accept")
	}
	// received a token. Close this connection.
	require.NoError(t, conn.CloseWithError(0, ""))

	time.Sleep(5 * time.Millisecond) // advance the synctest clock, so that very short tokens expire
	conn, err = quic.Dial(ctx, n.NewConn(), server.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{TokenStore: ts}))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	select {
	case addrVerified := <-addrVerifiedChan:
		// this time, the address was verified using the token
		if expectTokenUsed {
			require.True(t, addrVerified)
		} else {
			require.False(t, addrVerified)
		}

	case <-time.After(time.Second):
		t.Fatal("timeout waiting for addr verified")
	}
	select {
	case <-gets:
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for token store get")
	}
	select {
	case <-acceptChan:
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for accept")
	}
}

func TestInvalidToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 10 * time.Millisecond
		clientPacketConn, serverPacketConn, closeFn := newSimnetLink(t, rtt)
		defer closeFn(t)

		// The validity period of the retry token is the handshake timeout,
		// which is twice the handshake idle timeout.
		// By setting the handshake timeout shorter than the RTT, the token will have
		// expired by the time it reaches the server.
		serverConfig := getQuicConfig(&quic.Config{HandshakeIdleTimeout: rtt / 5})

		tr := &quic.Transport{
			Conn:                serverPacketConn,
			VerifySourceAddress: func(net.Addr) bool { return true },
		}
		addTracer(tr)
		defer tr.Close()

		server, err := tr.Listen(getTLSConfig(), serverConfig)
		require.NoError(t, err)
		defer server.Close()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err = quic.Dial(ctx, clientPacketConn, server.Addr(), getTLSClientConfig(), nil)
		var transportErr *quic.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, quic.InvalidToken, transportErr.ErrorCode)
	})
}

func TestGetConfigForClient(t *testing.T) {
	var calledFrom net.Addr
	serverConfig := getQuicConfig(&quic.Config{EnableDatagrams: true})
	serverConfig.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		conf := serverConfig.Clone()
		conf.EnableDatagrams = true
		calledFrom = info.RemoteAddr
		return getQuicConfig(conf), nil
	}
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), serverConfig)
	require.NoError(t, err)

	acceptDone := make(chan struct{})
	go func() {
		_, err := ln.Accept(context.Background())
		require.NoError(t, err)
		close(acceptDone)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{EnableDatagrams: true}))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	cs := conn.ConnectionState()
	require.True(t, cs.SupportsDatagrams.Remote, "server should advertise datagram support")
	require.True(t, cs.SupportsDatagrams.Local, "client should have datagram support enabled")

	select {
	case <-acceptDone:
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for accept")
	}

	require.NoError(t, ln.Close())
	require.Equal(t, conn.LocalAddr().(*net.UDPAddr).Port, calledFrom.(*net.UDPAddr).Port)
}

func TestGetConfigForClientErrorsConnectionRejection(t *testing.T) {
	ln, err := quic.Listen(
		newUDPConnLocalhost(t),
		getTLSConfig(),
		getQuicConfig(&quic.Config{
			GetConfigForClient: func(info *quic.ClientInfo) (*quic.Config, error) {
				return nil, errors.New("rejected")
			},
		}),
	)
	require.NoError(t, err)

	acceptChan := make(chan bool, 1)
	go func() {
		_, err := ln.Accept(context.Background())
		acceptChan <- err == nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(nil))
	var transportErr *quic.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.Equal(t, qerr.ConnectionRefused, transportErr.ErrorCode)

	// verify no connection was accepted
	ln.Close()
	require.False(t, <-acceptChan)
}

func TestNoPacketsSentWhenClientHelloFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetwork(t)
		conn := n.NewConn()

		packetChan := make(chan struct{}, 1)
		go func() {
			for {
				_, _, err := conn.ReadFrom(make([]byte, protocol.MaxPacketBufferSize))
				if err != nil {
					return
				}
				select {
				case packetChan <- struct{}{}:
				default:
				}
			}
		}()

		tlsConf := getTLSClientConfig()
		tlsConf.NextProtos = []string{""}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := quic.Dial(ctx, n.NewConn(), conn.LocalAddr(), tlsConf, getQuicConfig(nil))

		var transportErr *quic.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.True(t, transportErr.ErrorCode.IsCryptoError())
		require.ErrorContains(t, err, "tls: invalid NextProtos value")

		// verify no packets were sent
		select {
		case <-packetChan:
			t.Fatal("received unexpected packet")
		case <-time.After(50 * time.Millisecond):
			// no packets received, as expected
		}
	})
}

func TestServerTransportClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetwork(t)
		tlsServerConf := getTLSConfig()
		tr := &quic.Transport{Conn: n.NewConn()}
		server, err := tr.Listen(tlsServerConf, getQuicConfig(nil))
		require.NoError(t, err)
		defer server.Close()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		// the first conn is accepted by the server...
		conn1, err := quic.Dial(
			ctx,
			n.NewConn(),
			server.Addr(),
			getTLSClientConfig(),
			getQuicConfig(&quic.Config{MaxIdleTimeout: 50 * time.Millisecond}),
		)
		require.NoError(t, err)

		sconn, err := server.Accept(ctx)
		require.NoError(t, err)
		require.Equal(t, conn1.LocalAddr(), sconn.RemoteAddr())

		// ...the second conn isn't, it remains in the server's accept queue
		conn2, err := quic.Dial(
			ctx,
			n.NewConn(),
			server.Addr(),
			getTLSClientConfig(),
			getQuicConfig(&quic.Config{MaxIdleTimeout: 50 * time.Millisecond}),
		)
		require.NoError(t, err)

		synctest.Wait()

		// closing the Transport abruptly terminates connections
		require.NoError(t, tr.Close())

		select {
		case <-sconn.Context().Done():
			require.ErrorIs(t, context.Cause(sconn.Context()), quic.ErrTransportClosed)
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		// no CONNECTION_CLOSE frame is sent to the peers
		select {
		case <-conn1.Context().Done():
			require.ErrorIs(t, context.Cause(conn1.Context()), &quic.IdleTimeoutError{})
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
		select {
		case <-conn2.Context().Done():
			require.ErrorIs(t, context.Cause(conn2.Context()), &quic.IdleTimeoutError{})
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		// Accept should error after the transport was closed
		ctx, cancel = context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		accepted, err := server.Accept(ctx)
		require.ErrorIs(t, err, quic.ErrTransportClosed)
		require.Nil(t, accepted)
	})
}
