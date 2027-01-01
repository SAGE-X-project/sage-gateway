package verify_test

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"

	"github.com/sage-x-project/sage-gateway/pkg/gateway/verify"
)

// with returns a request of alice that covers the header too.
func (w *world) with(t *testing.T, name, value string) message {
	t.Helper()
	m := w.alice(t)
	m.header.Set(name, value)
	return w.resign(t, m, strings.ToLower(name))
}

// diagnostic returns the detail of the one event since the last call.
func (w *world) diagnostic(t *testing.T) string {
	t.Helper()
	ev := w.events.Take()
	if len(ev) != 1 || ev[0].Outcome != obs.OutcomeDiagnostic {
		t.Fatalf("events %+v, want one diagnostic", ev)
	}
	return ev[0].Detail.String()
}

// signed requires an answer of the gateway itself: signed and without a body.
func (w *world) signed(t *testing.T, m message, status int) answer {
	t.Helper()
	a := send(t, w.origin, m)
	if a.status != status || a.body != "" || a.header.Get("Signature") == "" {
		t.Errorf("answer %+v, want a signed %d without a body", a, status)
	}
	return a
}

// A sender says nothing about the connection to the upstream. In particular the
// upstream gets every header that is meant for it.
func TestHopByHopHeaders(t *testing.T) {
	w := newWorld(t, nil)
	var got http.Header
	w.upstream = func(_ http.ResponseWriter, r *http.Request) { got = r.Header }
	m := w.alice(t)
	for name, value := range map[string]string{
		"Connection": "X-SAGE-Verified-DID, X-Other, Upgrade", "X-Other": "1", "Upgrade": "websocket", "Te": "trailers", "Keep-Alive": "1", "Proxy-Authorization": "1",
	} {
		m.header.Set(name, value)
	}
	w.accepted(t, w.resign(t, m, "connection", "x-other", "upgrade", "te", "keep-alive", "proxy-authorization"))
	if !slices.Equal(got.Values(verify.HeaderVerifiedDID), []string{didA}) || got.Get("X-Other") != "1" {
		t.Errorf("the upstream got %v", got)
	}
	for _, name := range []string{"Connection", "Upgrade", "Te", "Keep-Alive", "Proxy-Authorization"} {
		if got.Get(name) != "" {
			t.Errorf("the upstream got %s: %s", name, got.Get(name))
		}
	}
}

// An upstream that changes the protocol by itself does not keep a connection.
func TestSwitchingProtocols(t *testing.T) {
	w := newWorld(t, nil)
	closed := make(chan struct{})
	w.upstream = func(rw http.ResponseWriter, _ *http.Request) {
		c, _, err := rw.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_, _ = io.Copy(io.Discard, c)
		close(closed)
	}
	w.signed(t, w.alice(t), http.StatusBadGateway)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Error("the connection to the upstream is still open")
	}
}

// The operator gives a part of the upstream away, and no path leaves it.
func TestDotSegments(t *testing.T) {
	w := newWorld(t, nil)
	var got string
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.RequestURI }))
	defer up.Close()
	h, err := verify.ReverseProxy(parseURL(t, up.URL+"/public/"), verify.Options{Agent: w.agent, Origin: w.origin, Plaintext: httpwire.PlaintextLoopback})
	if err != nil {
		t.Fatal(err)
	}
	w.server.Config.Handler = h
	for path, want := range map[string]string{
		"/..": "", "/../admin": "", "/a/../../admin": "", "/%2e%2e/admin": "", "/.%2E/admin": "", "/a%2F..%2F..%2Fadmin": "", "/..;x/admin": "", "/..%5cadmin": "",
		"/a..b/...": "/public/a..b/...", "/a//b/./c?x=../..": "/public/a//b/./c?x=../..", "/": "/public/",
	} {
		got = ""
		m := w.alice(t)
		m.path = path
		m = w.resign(t, m)
		if want == "" {
			w.signed(t, m, http.StatusBadRequest)
			if d := w.diagnostic(t); !strings.Contains(d, "path") {
				t.Errorf("%s: %s", path, d)
			}
		} else if a := send(t, w.origin, m); a.status != http.StatusOK {
			t.Errorf("%s: %+v", path, a)
		}
		if got != want {
			t.Errorf("%s: the upstream got %q, want %q", path, got, want)
		}
	}
}

// The body is not what the signature says when somebody changes how it is
// encoded.
func TestContentEncoding(t *testing.T) {
	w := newWorld(t, nil)
	var got string
	w.upstream = func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("Content-Encoding") }
	if w.accepted(t, w.with(t, "Content-Encoding", "br")); got != "br" {
		t.Errorf("covered: the upstream got %q", got)
	}
	m := w.alice(t)
	m.header.Set("Content-Encoding", "br")
	w.refused(t, m, obs.ReasonCoverage)
}

// The signature of a response does not cover Content-Encoding, so the gateway
// asks for none and sends none.
func TestEncodedAnswers(t *testing.T) {
	w := newWorld(t, nil)
	var asked string
	w.upstream = func(rw http.ResponseWriter, r *http.Request) {
		asked = r.Header.Get("Accept-Encoding")
		rw.Header().Set("Content-Type", "text/plain")
		rw.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(rw)
		_, _ = io.WriteString(z, "plain")
		_ = z.Close()
	}
	if a := w.accepted(t, w.with(t, "Accept-Encoding", "br")); a.body != "plain" || a.header.Get("Content-Encoding") != "" || asked != "gzip" {
		t.Errorf("%+v, asked for %q", a, asked)
	}
	w.upstream = func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header()["Content-Encoding"] = []string{"identity", "br"}
		_, _ = io.WriteString(rw, "packed")
	}
	w.signed(t, w.alice(t), http.StatusBadGateway)
	if d := w.diagnostic(t); !strings.Contains(d, "Content-Encoding") {
		t.Error(d)
	}
}

// What the upstream did not finish, or what is too long, is answered by the
// gateway, and the log says why.
func TestUnusableAnswers(t *testing.T) {
	w := newWorld(t, nil)
	for name, c := range map[string]struct {
		upstream http.HandlerFunc
		want     string
	}{
		"over the limit": {func(rw http.ResponseWriter, _ *http.Request) {
			for range 17 {
				if _, err := rw.Write(make([]byte, 1<<20)); err != nil {
					return
				}
			}
		}, "limit"},
		"truncated": {func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(rw, "the first half")
		}, "EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			w.upstream = c.upstream
			w.signed(t, w.alice(t), http.StatusBadGateway)
			if d := w.diagnostic(t); !strings.Contains(d, c.want) {
				t.Error(d)
			}
		})
	}
}

func TestHostOfTheUpstream(t *testing.T) {
	w := newWorld(t, func(_ *world, o *verify.Options) { o.Origin = "https://mcp.example.com" })
	var got string
	w.upstream = func(_ http.ResponseWriter, r *http.Request) { got = r.Host }
	w.accepted(t, w.alice(t))
	if !strings.HasPrefix(got, "127.0.0.1:") {
		t.Errorf("the upstream got the Host %q, want its own", got)
	}
}
