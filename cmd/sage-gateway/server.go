package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/obs"

	"github.com/sage-x-project/sage-gateway/internal/eventlog"
	"github.com/sage-x-project/sage-gateway/internal/loopback"
	"github.com/sage-x-project/sage-gateway/internal/private"
)

// Whoever waits has to wait longer, to get an answer: a local client for the
// client mode, and that for the serve mode, which has verify.DefaultTimeout for
// its upstream.
const (
	writeTimeout  = 120 * time.Second
	clientTimeout = 110 * time.Second
)

// connectionOptions are those for the connections of the client mode.
func connectionOptions(maxBody int64) fetch.Options {
	o := fetch.DefaultOptions()
	o.MaxResponseBytes, o.Timeout = maxBody, clientTimeout
	return o
}

// localListener reports whether only programs on this computer reach a listener
// on addr.
func localListener(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && loopback.Host(host)
}

// loadTLS returns the configuration for a certificate and its key. Like the
// passphrase, the key must not be readable by others.
func loadTLS(cert, key string) (*tls.Config, error) {
	certPEM, err := os.ReadFile(cert) // #nosec G304 -- path supplied by the operator
	if err != nil {
		return nil, fmt.Errorf("-tls-cert: %w", err)
	}
	f, err := private.Open(key)
	if err != nil {
		return nil, fmt.Errorf("-tls-key %q: %w", key, err)
	}
	defer func() { _ = f.Close() }()
	keyPEM, err := io.ReadAll(io.LimitReader(f, 1<<20))
	defer clear(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("-tls-key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("-tls-cert and -tls-key: %w", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, nil
}

// remoteKey is the context key for the address of the connection.
type remoteKey struct{}

// tracer writes the events of the core to a log, with the address of the
// connection, which an operator needs to stop a sender. What comes from the
// message itself is in obs.Detail, escaped and marked as unverified.
type tracer struct{ log *slog.Logger }

func (t tracer) Trace(ctx context.Context, e obs.Event) {
	log := t.log
	if remote, ok := ctx.Value(remoteKey{}).(string); ok {
		log = log.With("remote", remote)
	}
	obs.SlogTracer{Logger: log}.Trace(ctx, e)
}

// server is an http.Server with a limit for its connections. With HTTP/2 a
// connection would stand for many requests, so there is only HTTP/1.1.
type server struct {
	*http.Server
	maxConnections int
}

func newServer(addr string, h http.Handler, s core.Settings) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Server{
		Addr: addr, Handler: reportPanic(h), Protocols: protocols,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: writeTimeout, IdleTimeout: 120 * time.Second,
		// Over the limit of the core the endpoint refuses, as it does for any
		// other reason; net/http answers 431 only well above it.
		MaxHeaderBytes:               2 * core.SpecMaxHeaderBytes,
		DisableGeneralOptionsHandler: true, // "OPTIONS *" is a request like others
		ErrorLog:                     eventlog.New(s, obs.StageRead),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, remoteKey{}, c.RemoteAddr().String())
		},
	}
}

// reportPanic logs a panic of h with its stack, for which an obs.Detail has no
// room, and closes the connection as net/http does.
func reportPanic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if err, ok := v.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
				value := obs.Unverified(fmt.Sprint(v)) // it can quote the request
				slog.Error("panic in a request", slog.Group("panic", "value", value.String(), "unverified", value.Unverified()), "stack", string(debug.Stack()))
			}
			panic(http.ErrAbortHandler)
		}()
		h.ServeHTTP(w, r)
	})
}

// serve takes connections from l until the server is closed.
func (s *server) serve(l *net.TCPListener) error {
	limited := limit(l, s.maxConnections)
	if s.TLSConfig != nil {
		return s.ServeTLS(limited, "", "")
	}
	return s.Serve(limited)
}

// limitedListener has a number of connections at the same time. The next one
// waits with the operating system until another one ends, which the timeouts of
// the server make sure of.
type limitedListener struct {
	*net.TCPListener
	places chan struct{}
	once   sync.Once
	closed chan struct{}
}

func limit(l *net.TCPListener, connections int) *limitedListener {
	return &limitedListener{TCPListener: l, places: make(chan struct{}, connections), closed: make(chan struct{})}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.places <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	c, err := l.AcceptTCP()
	if err != nil {
		<-l.places
		return nil, err
	}
	return &limitedConn{TCPConn: c, leave: sync.OnceFunc(func() { <-l.places })}, nil
}

func (l *limitedListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.TCPListener.Close()
}

type limitedConn struct {
	*net.TCPConn
	leave func()
}

func (c *limitedConn) Close() error {
	defer c.leave()
	return c.TCPConn.Close()
}

// run makes a server and serves until a signal ends it.
func run(newMode func(context.Context, []string, source) (*server, error), args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv, err := newMode(ctx, args, configured)
	if err != nil {
		return err
	}
	addr, err := net.ResolveTCPAddr("tcp", srv.Addr)
	if err != nil {
		return err
	}
	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.serve(l) }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
