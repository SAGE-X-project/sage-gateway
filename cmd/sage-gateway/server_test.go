package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/replay"

	"github.com/sage-x-project/sage-gateway/internal/gatewaytest"
	"github.com/sage-x-project/sage-gateway/internal/private"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/verify"
)

// logBuffer is a log that the server writes while a test reads it.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// wait returns the line of the log that has text.
func (l *logBuffer) wait(t *testing.T, text string) string {
	t.Helper()
	for range 500 {
		for line := range strings.Lines(l.String()) {
			if strings.Contains(line, text) {
				return line
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the log does not have %q: %s", text, l)
	return ""
}

func captureLog(t *testing.T) *logBuffer {
	t.Helper()
	log := &logBuffer{}
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(log, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	return log
}

// testServer serves h as both modes do and returns its address.
func testServer(t *testing.T, maxConnections int, h http.Handler) string {
	t.Helper()
	l := listen(t)
	srv := newServer(l.Addr().String(), h, gatewaytest.Settings(t, tracer{slog.Default()}))
	start(t, &server{Server: srv, maxConnections: maxConnections}, l)
	return l.Addr().String()
}

func dial(t *testing.T, addr, text string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, text); err != nil {
		t.Fatal(err)
	}
	return c
}

// within returns what comes in the time d.
func within(t *testing.T, c net.Conn, d time.Duration) string {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(d)); err != nil {
		t.Fatal(err)
	}
	all, err := io.ReadAll(c)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	return string(all)
}

const get = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"

// Strangers hold no more connections than the limit, and whoever waits gets a
// place when one of them leaves.
func TestConnectionLimit(t *testing.T) {
	addr := testServer(t, 2, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "done") }))
	first, _ := dial(t, addr, ""), dial(t, addr, "")
	third := dial(t, addr, get)
	if got := within(t, third, 300*time.Millisecond); got != "" {
		t.Errorf("a connection over the limit got %q", got)
	}
	_ = first.Close()
	if got := within(t, third, 10*time.Second); !strings.HasSuffix(got, "done") {
		t.Errorf("after one has left: %q", got)
	}
	for range 5 { // each gives its place back
		if got := within(t, dial(t, addr, get), 10*time.Second); !strings.HasSuffix(got, "done") {
			t.Errorf("%q", got)
		}
	}
}

// Both modes take the limit from their flag.
func TestMaxConnections(t *testing.T) {
	s := newSetup(t)
	for name, c := range map[string]struct {
		start func(context.Context, []string, source) (*server, error)
		args  []string
	}{
		"serve":  {newServe, s.args(bob, "-upstream", "http://127.0.0.1:1", "-origin", "https://mcp.example.com")},
		"client": {newClient, s.args(alice, "-upstream", "https://mcp.example.com", "-peer-did", bob)},
	} {
		t.Run(name, func(t *testing.T) {
			srv, err := c.start(ctx, append(c.args, "-max-connections", "1"), s.source)
			if err != nil {
				t.Fatal(err)
			}
			l := listen(t)
			start(t, srv, l)
			first := dial(t, l.Addr().String(), "")
			second := dial(t, l.Addr().String(), get)
			if got := within(t, second, 300*time.Millisecond); got != "" {
				t.Errorf("the second connection got %q", got)
			}
			_ = first.Close()
			if got := within(t, second, 10*time.Second); !strings.HasPrefix(got, "HTTP/1.1 40") {
				t.Errorf("after the first has left: %q", got)
			}
		})
	}
}

// A request that does not arrive in time gets the answer to every refused one.
func TestLateBody(t *testing.T) {
	s := newSetup(t)
	srv, err := newServe(ctx, s.args(bob, "-upstream", "http://127.0.0.1:1", "-origin", "https://mcp.example.com"), s.source)
	if err != nil {
		t.Fatal(err)
	}
	srv.ReadTimeout = 300 * time.Millisecond
	l := listen(t)
	start(t, srv, l)
	c := dial(t, l.Addr().String(), "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\nSignature-Input: sig1=(\"@method\");keyid=\""+alice+"\"\r\nSignature: sig1=:AQID:\r\n\r\nhalf")
	got := within(t, c, 10*time.Second)
	if !strings.HasPrefix(got, "HTTP/1.1 401 ") || !strings.HasSuffix(got, "\r\n\r\nauthentication failed") {
		t.Errorf("%q", got)
	}
}

// A server stops although all places are taken and the next Accept waits.
func TestListenerCloses(t *testing.T) {
	l := limit(listen(t), 1)
	dial(t, l.Addr().String(), "")
	held, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	ended := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		ended <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if err := l.Close(); err != nil {
		t.Error(err)
	}
	select {
	case err := <-ended:
		if !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("Accept goes on")
	}
}

// Nobody holds a connection for long by sending or reading slowly.
func TestServerTimeouts(t *testing.T) {
	srv := newServer("", http.NotFoundHandler(), gatewaytest.Settings(t, nil))
	for name, d := range map[string]time.Duration{
		"ReadHeaderTimeout": srv.ReadHeaderTimeout, "ReadTimeout": srv.ReadTimeout, "WriteTimeout": srv.WriteTimeout, "IdleTimeout": srv.IdleTimeout,
	} {
		if d <= 0 || d > 2*time.Minute {
			t.Errorf("%s is %v", name, d)
		}
	}
	if o := connectionOptions(1000); o.MaxResponseBytes != 1000 || o.Timeout <= 0 || verify.DefaultTimeout >= o.Timeout || o.Timeout >= srv.WriteTimeout {
		t.Errorf("serve %v, client %+v, WriteTimeout %v: whoever waits has to wait longer", verify.DefaultTimeout, o, srv.WriteTimeout)
	}
}

// What the server answers by itself does not differ from what the gateway
// answers, as far as net/http allows.
func TestRequestsWithoutSignature(t *testing.T) {
	log := captureLog(t)
	s := newSetup(t)
	l := listen(t)
	server, err := newServe(ctx, s.args(bob, "-listen", l.Addr().String(), "-upstream", "http://127.0.0.1:1", "-origin", "http://"+l.Addr().String()), s.source)
	if err != nil {
		t.Fatal(err)
	}
	start(t, server, l)
	for name, c := range map[string]struct{ request, status string }{
		"OPTIONS *":      {"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n", "401"},
		"large headers":  {"GET / HTTP/1.1\r\nHost: x\r\nX: " + strings.Repeat("a", 70<<10) + "\r\n\r\n", "401"},
		"larger headers": {"GET / HTTP/1.1\r\nHost: x\r\nX: " + strings.Repeat("a", 132<<10) + "\r\n\r\n", "431"},
	} {
		got := within(t, dial(t, l.Addr().String(), c.request), 10*time.Second)
		if !strings.HasPrefix(got, "HTTP/1.1 "+c.status+" ") || c.status == "401" && !strings.HasSuffix(got, "\r\n\r\nauthentication failed") {
			t.Errorf("%s: %q", name, got)
		}
	}
	if !strings.Contains(log.String(), "outcome=rejected") {
		t.Errorf("the log has no refusal: %s", log)
	}
}

// net/http writes lines that quote a stranger. They are marked, escaped and cut
// like everything else that a stranger says.
func TestLinesOfTheServer(t *testing.T) {
	log := captureLog(t)
	s := newSetup(t)
	cert, key, roots := certificate(t)
	server, err := newServe(ctx, s.args(bob, "-listen", "0.0.0.0:8443", "-upstream", "http://127.0.0.1:1", "-origin", "https://mcp.example.com", "-tls-cert", cert, "-tls-key", key), s.source)
	if err != nil {
		t.Fatal(err)
	}
	l := listen(t)
	start(t, server, l)
	forged := "x\nlevel=ERROR msg=forged"
	c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{forged, strings.Repeat("y", 250), strings.Repeat("z", 250)},
	})
	if err == nil {
		_ = c.Close()
		t.Fatal("the server took an unknown protocol")
	}
	line := log.wait(t, "TLS handshake error")
	if !strings.Contains(line, "detail.unverified=true") || !strings.Contains(line, "msg=sage") || strings.Contains(line, "zzz") || strings.Contains(log.String(), "\nlevel=ERROR") {
		t.Errorf("the log has %q", line)
	}
	// There is only HTTP/1.1, where a connection is one request at a time.
	c, err = tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if p := c.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Errorf("the server chose %q", p)
	}
	if v := server.TLSConfig.MinVersion; v != tls.VersionTLS12 {
		t.Errorf("the lowest version is %s", tls.VersionName(v))
	}
}

func TestPanic(t *testing.T) {
	log := captureLog(t)
	addr := testServer(t, 1, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("x\n" + strings.Repeat("z", 300)) }))
	if got := within(t, dial(t, addr, get), 10*time.Second); got != "" {
		t.Errorf("%q", got)
	}
	if line := log.wait(t, "panic in a request"); !strings.Contains(line, "TestPanic") || !strings.Contains(line, "zzz") || !strings.Contains(line, "panic.unverified=true") || strings.Contains(log.String(), strings.Repeat("z", 300)) {
		t.Errorf("the log has %q", line)
	}
}

// shared are the modes of files that others can read.
var shared = []os.FileMode{0o640, 0o604}

func TestPrivateKeyFile(t *testing.T) {
	s := newSetup(t)
	cert, key, _ := certificate(t)
	for _, mode := range shared {
		if err := os.Chmod(key, mode); err != nil {
			t.Fatal(err)
		}
		_, err := newServe(ctx, s.args(bob, "-upstream", "http://127.0.0.1:1", "-origin", "https://mcp.example.com", "-tls-cert", cert, "-tls-key", key), s.source)
		if !errors.Is(err, private.ErrMode) || !strings.Contains(err.Error(), "-tls-key") {
			t.Errorf("%v: %v", mode, err)
		}
	}
}

// The log does not have what can be an access key, and warns when requests cross
// the network in the clear.
func TestUpstreamInTheLog(t *testing.T) {
	s := newSetup(t)
	for upstream, c := range map[string]struct {
		shown string
		warn  bool
	}{
		"http://127.0.0.1:3000/base?key=hunter2": {"http://127.0.0.1:3000/base", false},
		"https://tools.example.com?key=hunter2":  {"https://tools.example.com", false},
		"http://tools.example.com?key=hunter2":   {"http://tools.example.com", true},
	} {
		log := captureLog(t)
		if _, err := newServe(ctx, s.args(bob, "-upstream", upstream, "-origin", "https://mcp.example.com"), s.source); err != nil {
			t.Fatal(err)
		}
		if got := log.String(); !strings.Contains(got, "upstream="+c.shown+" ") || strings.Contains(got, "hunter2") || strings.Contains(got, "level=WARN") != c.warn {
			t.Errorf("%s: %s", upstream, got)
		}
	}
}

// pair runs both modes, and returns the address of the client mode and the log.
func pair(t *testing.T, upstream http.HandlerFunc, serveFlags, clientFlags []string) (string, *logBuffer, *setup, *setup) {
	t.Helper()
	log := captureLog(t)
	a, b := newSetup(t), newSetup(t) // each with a clock
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	l := listen(t)
	origin := "http://" + l.Addr().String()
	srv, err := newServe(ctx, append(b.args(bob, "-listen", l.Addr().String(), "-upstream", up.URL, "-origin", origin), serveFlags...), b.source)
	if err != nil {
		t.Fatal(err)
	}
	start(t, srv, l)
	l = listen(t)
	client, err := newClient(ctx, append(a.args(alice, "-upstream", origin, "-peer-did", bob), clientFlags...), a.source)
	if err != nil {
		t.Fatal(err)
	}
	start(t, client, l)
	for _, s := range []*setup{a, b} {
		s.clock.Advance(time.Hour)
	}
	return "http://" + l.Addr().String(), log, a, b
}

func post(t *testing.T, url, body string) (int, int) {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, len(got)
}

func TestMaxAge(t *testing.T) {
	local, log, _, b := pair(t, func(http.ResponseWriter, *http.Request) {}, []string{"-max-age", "1m"}, nil)
	if status, _ := post(t, local, "x"); status != http.StatusOK {
		t.Fatalf("status %d: %s", status, log)
	}
	b.clock.Advance(time.Minute + time.Second)
	if status, _ := post(t, local, "x"); status != http.StatusBadGateway || !strings.Contains(log.String(), "reason=stale") {
		t.Errorf("a signature of a minute ago: %d, %s", status, log)
	}
}

func TestMaxBody(t *testing.T) {
	size := 0
	upstream := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, size)) }
	t.Run("default", func(t *testing.T) {
		local, _, _, _ := pair(t, upstream, nil, nil)
		size = 16 << 20
		if status, n := post(t, local, strings.Repeat("a", 16<<20)); status != http.StatusOK || n != size {
			t.Errorf("16 MiB both ways: %d, %d bytes", status, n)
		}
	})
	t.Run("serve", func(t *testing.T) {
		local, log, _, _ := pair(t, upstream, []string{"-max-body", "1000"}, nil)
		size = 1000
		if status, n := post(t, local, strings.Repeat("a", 1000)); status != http.StatusOK || n != size {
			t.Errorf("at the limit: %d, %d bytes", status, n)
		}
		if status, _ := post(t, local, strings.Repeat("a", 1001)); status != http.StatusBadGateway || !strings.Contains(log.String(), "reason=too_large") {
			t.Errorf("a request over the limit: %d, %s", status, log)
		}
		size = 1001
		if status, n := post(t, local, "a"); status != http.StatusBadGateway || n != 0 || !strings.Contains(log.String(), "over the limit") {
			t.Errorf("an answer over the limit: %d, %d bytes, %s", status, n, log)
		}
	})
	t.Run("client", func(t *testing.T) {
		local, log, _, _ := pair(t, upstream, nil, []string{"-max-body", "1000"})
		size = 1001
		if status, n := post(t, local, "a"); status != http.StatusBadGateway || n != 0 || !strings.Contains(log.String(), "reason=too_large") {
			t.Errorf("an answer over the limit: %d, %d bytes, %s", status, n, log)
		}
	})
}

// -trusted also keeps strangers from sending their body.
func TestTrustedBeforeTheBody(t *testing.T) {
	s := newSetup(t)
	l := listen(t)
	trusted := fmt.Sprintf("%s=%x", alice, gatewaytest.Key(t, 1).Public().Bytes())
	server, err := newServe(ctx, s.args(bob, "-listen", l.Addr().String(), "-upstream", "http://127.0.0.1:1", "-origin", "http://"+l.Addr().String(), "-trusted", trusted), s.source)
	if err != nil {
		t.Fatal(err)
	}
	start(t, server, l)
	for d, answered := range map[string]bool{gatewaytest.Carol: true, alice: false} {
		c := dial(t, l.Addr().String(), "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\nSignature-Input: sig1=(\"@method\");keyid=\""+d+"\"\r\nSignature: sig1=:AQID:\r\n\r\n")
		if got := within(t, c, 300*time.Millisecond); (got != "") != answered {
			t.Errorf("%s: %q", d, got)
		}
	}
}

// The memory for nonces has a limit for one agent and one for all.
func TestNonceCapacity(t *testing.T) {
	s := newSetup(t)
	c := common{did: bob, storageDir: s.dir, passphraseFile: s.passphrase, network: "network.json", cacheTTL: time.Minute, maxBody: 1}
	agent, _, err := c.agent(ctx, s.source, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	s.clock.Advance(time.Hour)
	now, err := s.clock.Now()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	accepted := func(owner string, tries int) int {
		t.Helper()
		ok := 0
		for range tries {
			n++
			err := agent.Store.Reserve(context.Background(), replay.Reservation{
				Scope: replay.ScopeHTTPRequest, Owner: owner, ID: owner, Nonce: fmt.Sprintf("nonce-%016d", n), Created: now, MaxAge: time.Minute, Skew: core.RecommendedClockSkew,
			})
			if err == nil {
				ok++
			}
		}
		return ok
	}
	if got := accepted("one", 10_010); got != 10_000 {
		t.Errorf("%d requests of one agent", got)
	}
	total := 10_000
	for i := range 11 {
		total += accepted(fmt.Sprint("other", i), 9_000)
	}
	if total != 100_000 {
		t.Errorf("%d requests of all agents", total)
	}
}

func TestNetworkFileIsPrivate(t *testing.T) {
	s := newSetup(t)
	network := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(network, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range shared {
		if err := os.Chmod(network, mode); err != nil {
			t.Fatal(err)
		}
		_, err := newServe(ctx, append(s.args(bob, "-upstream", "http://127.0.0.1:1", "-origin", "https://mcp.example.com"), "-network", network), configured)
		if !errors.Is(err, private.ErrMode) || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("%v: %v", mode, err)
		}
	}
}
