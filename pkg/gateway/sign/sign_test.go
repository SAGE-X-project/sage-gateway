package sign_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"

	"github.com/sage-x-project/sage-gateway/internal/gatewaytest"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/sign"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/verify"
)

// world is the client gateway of alice. Its upstream is peer, which should be
// bob.
type world struct {
	events *gatewaytest.Events // of alice
	agent  httpwire.Config     // alice
	origin string              // of the upstream
	local  string              // where the gateway listens
	peer   http.HandlerFunc
}

func connections(t *testing.T) *fetch.Client {
	t.Helper()
	c, err := fetch.NewOperator(fetch.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newWorld(t *testing.T) *world {
	t.Helper()
	c := gatewaytest.NewClock()
	w := &world{events: &gatewaytest.Events{}}
	registry := gatewaytest.NewRegistry(c)
	for d, seed := range map[string]byte{gatewaytest.Alice: 1, gatewaytest.Bob: 2, gatewaytest.Carol: 3} {
		registry.Add(t, d, gatewaytest.Key(t, seed))
	}
	w.agent = gatewaytest.Agent(t, gatewaytest.Alice, gatewaytest.Key(t, 1), registry, c, gatewaytest.Settings(t, w.events))
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.peer(rw, r) }))
	t.Cleanup(up.Close)
	w.origin = up.URL
	h, err := sign.ForwardProxy(parseURL(t, up.URL), sign.Options{
		Agent: w.agent, Peer: gatewaytest.DID(t, gatewaytest.Bob), Connections: connections(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	local := httptest.NewServer(h)
	t.Cleanup(local.Close)
	w.local = local.URL
	return w
}

func parseURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// answers returns a gateway of the agent d that answers every request with body.
func (w *world) answers(t *testing.T, d string, key crypto.Signer, body string) http.Handler {
	t.Helper()
	agent := w.agent
	agent.Self, agent.Signer, agent.Settings = gatewaytest.DID(t, d), key, gatewaytest.Settings(t, nil)
	h, err := verify.Middleware(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(rw, body)
	}), verify.Options{Agent: agent, Origin: w.origin, Plaintext: httpwire.PlaintextLoopback})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// changed answers as h does, after change.
func changed(h http.Handler, change func(*httptest.ResponseRecorder) string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		body := change(rec)
		for name, values := range rec.Header() {
			rw.Header()[name] = values
		}
		rw.WriteHeader(rec.Code)
		_, _ = io.WriteString(rw, body)
	}
}

func (w *world) post(t *testing.T) (int, http.Header, string) {
	t.Helper()
	resp, err := http.Post(w.local+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

// The client gets nothing of an answer that the peer did not sign for its
// request (03 §4, E03-20).
func TestResponses(t *testing.T) {
	w := newWorld(t)
	bob := w.answers(t, gatewaytest.Bob, gatewaytest.Key(t, 2), "stolen")
	same := func(rec *httptest.ResponseRecorder) string { return rec.Body.String() }

	var earlier *httptest.ResponseRecorder
	w.peer = changed(bob, func(rec *httptest.ResponseRecorder) string { earlier = rec; return rec.Body.String() })
	if status, _, body := w.post(t); status != http.StatusOK || body != "stolen" || len(w.events.Take()) != 0 {
		t.Fatalf("a good answer: %d %q", status, body)
	}

	for name, c := range map[string]struct {
		peer http.HandlerFunc
		want []obs.Reason // none for a broken connection
	}{
		"unsigned":                          {func(rw http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(rw, "stolen") }, []obs.Reason{obs.ReasonMalformed}},
		"an unsigned error":                 {func(rw http.ResponseWriter, _ *http.Request) { http.Error(rw, "stolen", http.StatusForbidden) }, []obs.Reason{obs.ReasonMalformed}},
		"a request that bob did not accept": {func(rw http.ResponseWriter, _ *http.Request) { _ = httpsig.WriteAuthenticationFailure(rw, "stolen") }, []obs.Reason{obs.ReasonMalformed}},
		"signed by another agent":           {changed(w.answers(t, gatewaytest.Carol, gatewaytest.Key(t, 3), "stolen"), same), []obs.Reason{obs.ReasonPeerMismatch}},
		"signed with another key":           {changed(w.answers(t, gatewaytest.Bob, gatewaytest.Key(t, 3), "stolen"), same), []obs.Reason{obs.ReasonSignature}},
		"another body":                      {changed(bob, func(*httptest.ResponseRecorder) string { return "stole!" }), []obs.Reason{obs.ReasonDigest}},
		"no body":                           {changed(bob, func(*httptest.ResponseRecorder) string { return "" }), []obs.Reason{obs.ReasonDigest}},
		"another status":                    {changed(bob, func(r *httptest.ResponseRecorder) string { r.Code = http.StatusCreated; return r.Body.String() }), []obs.Reason{obs.ReasonSignature}},
		"another content type": {changed(bob, func(r *httptest.ResponseRecorder) string {
			r.Header().Set("Content-Type", "text/html")
			return r.Body.String()
		}), []obs.Reason{obs.ReasonSignature}},
		"two labels": {changed(bob, func(r *httptest.ResponseRecorder) string {
			for _, name := range []string{"Signature", "Signature-Input"} {
				v := r.Header().Get(name)
				r.Header().Set(name, v+", "+strings.Replace(v, "sig1=", "sig2=", 1))
			}
			return r.Body.String()
		}), []obs.Reason{obs.ReasonDuplicate}},
		"the answer to an earlier request": {changed(http.NotFoundHandler(), func(r *httptest.ResponseRecorder) string {
			r.Code = earlier.Code
			for name, values := range earlier.Header() {
				r.Header()[name] = values
			}
			return earlier.Body.String()
		}), []obs.Reason{obs.ReasonSignature}},
		"over the limit": {changed(bob, func(*httptest.ResponseRecorder) string { return strings.Repeat("a", 1<<20+1) }), []obs.Reason{obs.ReasonTooLarge}},
		"truncated": {changed(bob, func(r *httptest.ResponseRecorder) string {
			r.Header().Set("Content-Length", fmt.Sprint(r.Body.Len()))
			return r.Body.String()[:3]
		}), nil},
	} {
		t.Run(name, func(t *testing.T) {
			w.peer = c.peer
			status, header, body := w.post(t)
			header.Del("Date")
			header.Del("Content-Length")
			if status != http.StatusBadGateway || body != "" || len(header) != 0 {
				t.Errorf("the client got %d %v %q", status, header, body)
			}
			if got := w.events.Rejections(); !slices.Equal(got, c.want) {
				t.Errorf("reasons %v, want %v", got, c.want)
			}
		})
	}
}

// What the operator of the client gets to know about a failure is in the log and
// not in the answer.
func TestFailureIsReported(t *testing.T) {
	w := newWorld(t)
	w.peer = func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	if status, _, body := w.post(t); status != http.StatusBadGateway || body != "" {
		t.Errorf("%d %q", status, body)
	}
	if ev := w.events.Take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeDiagnostic || !ev[0].Detail.Unverified() || !strings.Contains(ev[0].Detail.String(), "EOF") {
		t.Errorf("%+v", ev)
	}
}

func TestOptions(t *testing.T) {
	w := newWorld(t)
	good := sign.Options{Agent: w.agent, Peer: gatewaytest.DID(t, gatewaytest.Bob), Connections: connections(t)}
	for _, upstream := range []string{"https://mcp.example.com:8443/base", "http://127.0.0.1:3000"} {
		if _, err := sign.ForwardProxy(parseURL(t, upstream), good); err != nil {
			t.Errorf("%s: %v", upstream, err)
		}
	}
	for _, upstream := range []string{
		"http://mcp.example.com",      // no TLS
		"https://MCP.example.com",     // not in normal form, which every request would fail for
		"https://mcp.example.com:443", // the same
		"ftp://mcp.example.com",
	} {
		if h, err := sign.ForwardProxy(parseURL(t, upstream), good); err == nil || h != nil {
			t.Errorf("%s is accepted", upstream)
		}
	}
	for name, change := range map[string]func(*sign.Options){
		"no agent":       func(o *sign.Options) { o.Agent = httpwire.Config{} },
		"no peer":        func(o *sign.Options) { o.Peer = did.DID{} },
		"no connections": func(o *sign.Options) { o.Connections = nil },
	} {
		o := good
		change(&o)
		if h, err := sign.ForwardProxy(parseURL(t, "https://mcp.example.com"), o); err == nil || h != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The gateway sends nothing when the certificate of the upstream is not valid.
func TestCertificate(t *testing.T) {
	w := newWorld(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the request was sent") }))
	srv.Config.ErrorLog = nil
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	h, err := sign.ForwardProxy(parseURL(t, srv.URL), sign.Options{Agent: w.agent, Peer: gatewaytest.DID(t, gatewaytest.Bob), Connections: connections(t)})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status %d", rec.Code)
	}
}
