package verify_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"

	"github.com/sage-x-project/sage-gateway/internal/gatewaytest"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/resolve"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/sign"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/verify"
)

const (
	didA = gatewaytest.Alice
	didB = gatewaytest.Bob
	didC = gatewaytest.Carol

	path    = "/mcp?tool=echo&q=%20"
	payload = `{"jsonrpc":"2.0","id":7,"method":"tools/call"}`
)

var ctx = context.Background()

// world is the gateway of bob on a loopback address, with an upstream behind it.
// The registry has alice, bob and carol.
type world struct {
	clock    *clock.Fixed
	registry *gatewaytest.Registry
	events   *gatewaytest.Events // of bob
	agent    httpwire.Config     // bob
	server   *httptest.Server
	origin   string // where the gateway listens
	target   string // the origin that alice signs for
	calls    atomic.Int32
	upstream http.HandlerFunc
}

func newWorld(t *testing.T, change func(*world, *verify.Options)) *world {
	t.Helper()
	w := &world{clock: gatewaytest.NewClock(), events: &gatewaytest.Events{}}
	w.registry = gatewaytest.NewRegistry(w.clock)
	for d, seed := range map[string]byte{didA: 1, didB: 2, didC: 3} {
		w.registry.Add(t, d, gatewaytest.Key(t, seed))
	}
	settings := gatewaytest.Settings(t, w.events)
	cached, err := resolve.NewCached(w.registry, w.clock, settings)
	if err != nil {
		t.Fatal(err)
	}
	w.agent = gatewaytest.Agent(t, didB, gatewaytest.Key(t, 2), resolve.Traced(cached, settings), w.clock, settings)
	w.upstream = func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.calls.Add(1)
		w.upstream(rw, r)
	}))
	t.Cleanup(up.Close)
	w.server = httptest.NewUnstartedServer(nil)
	w.origin = "http://" + w.server.Listener.Addr().String()
	w.target = w.origin
	o := verify.Options{Agent: w.agent, Origin: w.origin, Plaintext: httpwire.PlaintextLoopback, UnsignedHeaders: []string{"Accept"}}
	if change != nil {
		change(w, &o)
	}
	w.target = o.Origin
	h, err := verify.ReverseProxy(parseURL(t, up.URL), o)
	if err != nil {
		t.Fatal(err)
	}
	w.server.Config.Handler = h
	w.server.Start()
	t.Cleanup(w.server.Close)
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

// message is a signed request, which a test can change before it is sent.
type message struct {
	method, path, body string
	header             http.Header
}

// signAs signs a POST with the payload for the gateway. A zero created is now.
func (w *world) signAs(t *testing.T, who string, key crypto.Signer, p httpsig.Params) message {
	t.Helper()
	keyid, err := did.ParseKeyRef(who)
	if err != nil {
		t.Fatal(err)
	}
	s, err := httpsig.NewSigner(keyid, key)
	if err != nil {
		t.Fatal(err)
	}
	if now, _ := w.clock.Now(); p.Created == 0 {
		p.Created = now.Unix()
	}
	p.Nonce = rand.Text()
	m := message{method: http.MethodPost, path: path, body: payload, header: http.Header{}}
	m.header.Set("Content-Type", "application/json")
	m.header.Set("X-SAGE-DID", keyid.DID().String())
	m.header.Set("Date", time.Unix(p.Created, 0).UTC().Format(http.TimeFormat))
	fields, err := s.SignRequest(ctx, httpsig.Request{Method: m.method, Target: w.target + path, Header: m.header, Body: []byte(payload)}, p)
	if err != nil {
		t.Fatal(err)
	}
	fields.Apply(m.header)
	return m
}

func (w *world) alice(t *testing.T) message {
	t.Helper()
	return w.signAs(t, didA, gatewaytest.Key(t, 1), httpsig.Params{})
}

type answer struct {
	status int
	header http.Header
	body   string
}

func send(t *testing.T, origin string, m message) answer {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, m.method, origin+m.path, strings.NewReader(m.body))
	if err != nil {
		t.Fatal(err)
	}
	if m.header != nil {
		r.Header = m.header.Clone()
	}
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{resp.StatusCode, resp.Header, string(body)}
}

// accepted requires that m reaches the upstream.
func (w *world) accepted(t *testing.T, m message) answer {
	t.Helper()
	a := send(t, w.origin, m)
	if n := w.calls.Swap(0); a.status != http.StatusOK || n != 1 {
		t.Errorf("status %d, %d calls of the upstream, %+v", a.status, n, w.events.Take())
	}
	w.events.Take()
	return a
}

// refused requires the one answer to a request that does not verify, whatever
// the reason (03 §5, E03-17), and that the upstream got nothing.
func (w *world) refused(t *testing.T, m message, want obs.Reason) {
	t.Helper()
	a := send(t, w.origin, m)
	a.header.Del("Date")
	if wantHeader := (http.Header{
		"Cache-Control": {"no-store"}, "Content-Length": {"21"}, "Content-Type": {"text/plain; charset=utf-8"},
		"Www-Authenticate": {`Signature realm="sage-gateway"`},
	}); a.status != http.StatusUnauthorized || a.body != "authentication failed" || fmt.Sprint(a.header) != fmt.Sprint(wantHeader) {
		t.Errorf("answer %+v", a)
	}
	if n := w.calls.Swap(0); n != 0 {
		t.Errorf("%d calls of the upstream", n)
	}
	if got := w.events.Rejections(); !slices.Equal(got, []obs.Reason{want}) {
		t.Errorf("reasons %v, want %v", got, want)
	}
}

// clientOf returns the address of a client gateway of alice that talks to bob at
// upstream.
func (w *world) clientOf(t *testing.T, upstream string, roots *x509.CertPool) string {
	t.Helper()
	options := fetch.DefaultOptions()
	options.RootCAs = roots
	connections, err := fetch.NewOperator(options)
	if err != nil {
		t.Fatal(err)
	}
	h, err := sign.ForwardProxy(parseURL(t, upstream), sign.Options{
		Agent: gatewaytest.Agent(t, didA, gatewaytest.Key(t, 1), w.registry, w.clock, gatewaytest.Settings(t, nil)),
		Peer:  gatewaytest.DID(t, didB), Connections: connections, UnsignedHeaders: []string{"Mcp-Session-Id"},
	})
	if err != nil {
		t.Fatal(err)
	}
	local := httptest.NewServer(h)
	t.Cleanup(local.Close)
	return local.URL
}

// A request of a client that cannot sign goes through both gateways, and the
// answer comes back signed and verified.
func TestRoundTrip(t *testing.T) {
	w := newWorld(t, func(_ *world, o *verify.Options) { o.UnsignedHeaders = []string{"Accept", "Mcp-Session-Id"} })
	var got *http.Request
	var body []byte
	w.upstream = func(rw http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("Mcp-Session-Id", "s2")
		rw.Header().Set("X-Other", "1")
		rw.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(rw, `{"echo":`+string(body)+`}`)
	}
	local := w.clientOf(t, w.origin, nil)
	for _, c := range []struct{ method, uri, body string }{
		{http.MethodPost, path, payload},
		{http.MethodPut, "/a%2Fb/c?x=1;y=2", "text"},
		{http.MethodDelete, "/", ""},
	} {
		t.Run(c.method, func(t *testing.T) {
			a := send(t, local, message{c.method, c.uri, c.body, http.Header{
				"Content-Type": {"application/json"}, "Accept": {"application/json"}, "Mcp-Session-Id": {"s1"},
				"X-Role": {"admin"}, verify.HeaderVerifiedDID: {didC},
			}})
			if a.status != http.StatusAccepted || a.body != `{"echo":`+c.body+`}` || a.header.Get("Content-Type") != "application/json" ||
				a.header.Get("Mcp-Session-Id") != "s2" || a.header.Get("X-Other") != "" || a.header.Get("Signature") != "" {
				t.Errorf("the client got %+v", a)
			}
			if got.Method != c.method || got.RequestURI != c.uri || string(body) != c.body {
				t.Errorf("the upstream got %s %s %q", got.Method, got.RequestURI, body)
			}
			if h := got.Header; !slices.Equal(h.Values(verify.HeaderVerifiedDID), []string{didA}) || h.Get("Accept") != "application/json" ||
				h.Get("Mcp-Session-Id") != "s1" || h.Get("X-Role") != "" || h.Get("Signature") != "" || h.Get("Signature-Input") != "" {
				t.Errorf("the upstream got the headers %v", h)
			}
		})
	}
	if ev := w.events.Take(); len(ev) != 0 {
		t.Errorf("events %+v", ev)
	}
}

// Every answer of the upstream is signed for the request, errors included
// (03 §4).
func TestResponseIsSigned(t *testing.T) {
	w := newWorld(t, nil)
	w.upstream = func(rw http.ResponseWriter, _ *http.Request) { http.Error(rw, "no such tool", http.StatusNotFound) }
	m := w.alice(t)
	a := send(t, w.origin, m)
	v, err := httpsig.NewVerifier(w.clock, w.agent.Settings, w.agent.Store, w.registry)
	if err != nil {
		t.Fatal(err)
	}
	request := httpsig.Request{Method: m.method, Target: w.target + m.path, Header: m.header, Body: []byte(m.body)}
	got, err := v.VerifyResponse(ctx, httpsig.Response{Status: a.status, Header: a.header, Body: []byte(a.body)}, request, httpsig.Expect{DID: gatewaytest.DID(t, didB)})
	if err != nil || got.Signer().String() != didB || a.status != http.StatusNotFound || a.body != "no such tool\n" {
		t.Errorf("%+v, %v", a, err)
	}
	for _, component := range []string{`"@status"`, `"@method";req`, `"@target-uri";req`, `"@authority";req`, `"signature";req`, `"content-digest";req`, `"content-digest"`} {
		if !strings.Contains(a.header.Get("Signature-Input"), component) {
			t.Errorf("%s is not covered: %s", component, a.header.Get("Signature-Input"))
		}
	}
}

// The gateway rebuilds @target-uri from its configured origin, not from the
// connection (03 §2, E03-22).
func TestExternalOrigin(t *testing.T) {
	w := newWorld(t, func(_ *world, o *verify.Options) { o.Origin = "https://mcp.example.com:8443" })
	w.accepted(t, w.alice(t))
	w.target = w.origin
	w.refused(t, w.alice(t), obs.ReasonSignature)
}

// A signature with two labels is refused. Which of them counts must not be up to
// the order of a map (03 §1, E03-06).
func TestTwoLabels(t *testing.T) {
	w := newWorld(t, nil)
	w.accepted(t, w.alice(t))
	relabel := func(s string) string { return strings.Replace(s, "sig1=", "sig2=", 1) }
	for name, change := range map[string]func(h, other http.Header){
		"another agent second": func(h, other http.Header) {
			h.Set("Signature-Input", h.Get("Signature-Input")+", "+relabel(other.Get("Signature-Input")))
			h.Set("Signature", h.Get("Signature")+", "+relabel(other.Get("Signature")))
		},
		"another agent first": func(h, other http.Header) {
			h.Set("Signature-Input", relabel(other.Get("Signature-Input"))+", "+h.Get("Signature-Input"))
			h.Set("Signature", relabel(other.Get("Signature"))+", "+h.Get("Signature"))
		},
		"only in Signature-Input": func(h, other http.Header) {
			h.Set("Signature-Input", h.Get("Signature-Input")+", "+relabel(other.Get("Signature-Input")))
		},
		"only in Signature": func(h, other http.Header) {
			h.Set("Signature", h.Get("Signature")+", "+relabel(other.Get("Signature")))
		},
		"the same label twice": func(h, other http.Header) {
			h.Set("Signature-Input", h.Get("Signature-Input")+", "+other.Get("Signature-Input"))
			h.Set("Signature", h.Get("Signature")+", "+other.Get("Signature"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := w.alice(t)
			change(m.header, w.signAs(t, didC, gatewaytest.Key(t, 3), httpsig.Params{}).header)
			w.refused(t, m, obs.ReasonDuplicate)
		})
	}
	t.Run("two different labels", func(t *testing.T) {
		m := w.alice(t)
		m.header.Set("Signature", relabel(m.header.Get("Signature")))
		w.refused(t, m, obs.ReasonMalformed)
	})
}

// 03 §2, E03-07.
func TestRepeatedHeaders(t *testing.T) {
	w := newWorld(t, nil)
	for _, name := range []string{"Signature-Input", "Signature", "Content-Digest", "X-Sage-Did"} {
		t.Run(name, func(t *testing.T) {
			m := w.alice(t)
			m.header.Add(name, m.header.Get(name))
			w.refused(t, m, obs.ReasonDuplicate)
		})
	}
}

// A sender chooses these headers, and they are read before any signature is
// checked. The request has to get an answer and must not end the handler.
func TestMalformedSignatureHeadersAreRejected(t *testing.T) {
	w := newWorld(t, nil)
	const input, signature = `sig1=("@method");keyid="` + didA + `#key-1"`, `sig1=:AQID:`
	for _, tt := range []struct{ name, input, signature string }{
		{"lone colon in Signature", input, `sig1=:`},
		{"lone colon in a second Signature", input, `sig1=:AQID:, sig2=:`},
		{"lone quote in keyid", `sig1=();keyid="`, signature},
		{"lone quote in nonce", input + `;nonce="`, signature},
		{"semicolon in a quoted keyid", `sig1=("@method");keyid=";k"`, signature},
		{"component named twice", `sig1=("@method" "@method");keyid="` + didA + `#key-1"`, signature},
		{"both empty", "", ""},
		{"no value", "sig1", "sig1"},
		{"over 8 KiB", input + `;nonce="` + strings.Repeat("a", 8<<10) + `"`, signature},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := message{http.MethodPost, "/mcp", `{}`, http.Header{"Signature-Input": {tt.input}, "Signature": {tt.signature}}}
			a := send(t, w.origin, m)
			if n := w.calls.Swap(0); a.status != http.StatusUnauthorized || a.body != "authentication failed" || n != 0 {
				t.Errorf("status %d, %d calls of the upstream", a.status, n)
			}
			if got := w.events.Rejections(); len(got) != 1 {
				t.Errorf("reasons %v, want one", got)
			}
		})
	}
}

// Nothing that the signature covers can be changed. A refused request keeps its
// nonce, so the original still passes (03 §5, E03-18).
func TestTamperedRequests(t *testing.T) {
	w := newWorld(t, nil)
	for name, c := range map[string]struct {
		change func(*message)
		want   obs.Reason
	}{
		"method":                    {func(m *message) { m.method = http.MethodPut }, obs.ReasonSignature},
		"path":                      {func(m *message) { m.path = "/admin?tool=echo&q=%20" }, obs.ReasonSignature},
		"spelling of the path":      {func(m *message) { m.path = "/%6dcp?tool=echo&q=%20" }, obs.ReasonSignature},
		"query":                     {func(m *message) { m.path = "/mcp?tool=delete&q=%20" }, obs.ReasonSignature},
		"no query":                  {func(m *message) { m.path = "/mcp" }, obs.ReasonSignature},
		"body":                      {func(m *message) { m.body = strings.Replace(m.body, "7", "8", 1) }, obs.ReasonDigest},
		"no body":                   {func(m *message) { m.body = "" }, obs.ReasonDigest},
		"body and digest":           {func(m *message) { m.body = "{}"; m.header.Set("Content-Digest", httpsig.ContentDigest([]byte("{}"))) }, obs.ReasonSignature},
		"no digest":                 {func(m *message) { m.header.Del("Content-Digest") }, obs.ReasonCanonicalize},
		"content type":              {func(m *message) { m.header.Set("Content-Type", "text/plain") }, obs.ReasonSignature},
		"no content type":           {func(m *message) { m.header.Del("Content-Type") }, obs.ReasonCanonicalize},
		"date":                      {func(m *message) { m.header.Set("Date", "Fri, 01 Jan 2027 00:00:01 GMT") }, obs.ReasonSignature},
		"no date":                   {func(m *message) { m.header.Del("Date") }, obs.ReasonCanonicalize},
		"X-SAGE-DID":                {func(m *message) { m.header.Set("X-SAGE-DID", didC) }, obs.ReasonHeaderMismatch},
		"no X-SAGE-DID":             {func(m *message) { m.header.Del("X-SAGE-DID") }, obs.ReasonCanonicalize},
		"another agent":             {func(m *message) { replace(m, "Signature-Input", didA, didC); m.header.Set("X-SAGE-DID", didC) }, obs.ReasonSignature},
		"the algorithm":             {func(m *message) { replace(m, "Signature-Input", `;alg="ed25519"`, `;alg="es256k"`) }, obs.ReasonAlgorithm},
		"fewer components":          {func(m *message) { replace(m, "Signature-Input", ` "date"`, ``) }, obs.ReasonSignature},
		"body is not covered":       {func(m *message) { replace(m, "Signature-Input", ` "content-digest"`, ``) }, obs.ReasonCoverage},
		"the target is not covered": {func(m *message) { replace(m, "Signature-Input", ` "@target-uri"`, ``) }, obs.ReasonCoverage},
		"no nonce":                  {func(m *message) { m.header.Set("Signature-Input", before(m.header.Get("Signature-Input"), ";nonce=")) }, obs.ReasonParameters},
		"no signature":              {func(m *message) { m.header.Del("Signature"); m.header.Del("Signature-Input") }, obs.ReasonMalformed},
		"another signature": {func(m *message) {
			m.header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(make([]byte, 64))+":")
		}, obs.ReasonSignature},
		"a shorter signature": {func(m *message) {
			m.header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(make([]byte, 63))+":")
		}, obs.ReasonSignature},
	} {
		t.Run(name, func(t *testing.T) {
			m := w.alice(t)
			changed := m
			changed.header = m.header.Clone()
			c.change(&changed)
			w.refused(t, changed, c.want)
			w.accepted(t, m)
		})
	}
}

func replace(m *message, name, from, to string) {
	m.header.Set(name, strings.Replace(m.header.Get(name), from, to, 1))
}

func before(s, sep string) string {
	s, _, _ = strings.Cut(s, sep)
	return s
}

func TestReplay(t *testing.T) {
	w := newWorld(t, nil)
	m := w.alice(t)
	w.accepted(t, m)
	w.refused(t, m, obs.ReasonReplay)
	w.clock.Advance(4 * time.Minute)
	w.refused(t, m, obs.ReasonReplay)
}

// 03 §5, Timing. The clock skew is one minute.
func TestTiming(t *testing.T) {
	w := newWorld(t, nil)
	now, _ := w.clock.Now()
	at := func(d time.Duration, expires time.Duration) message {
		p := httpsig.Params{Created: now.Add(d).Unix()}
		if expires != 0 {
			p.Expires = now.Add(expires).Unix()
		}
		return w.signAs(t, didA, gatewaytest.Key(t, 1), p)
	}
	w.accepted(t, at(-5*time.Minute, 0))
	w.refused(t, at(-5*time.Minute-time.Second, 0), obs.ReasonStale)
	w.accepted(t, at(time.Minute, 0))
	w.refused(t, at(time.Minute+time.Second, 0), obs.ReasonFuture)
	w.accepted(t, at(-time.Minute, time.Second))
	w.refused(t, at(-time.Minute, -time.Second), obs.ReasonExpired)
}

// A gateway that has just started does not know which nonces were used, so it
// refuses what was signed before (03 §5, E03-12).
func TestRestart(t *testing.T) {
	w := newWorld(t, func(w *world, o *verify.Options) {
		store, err := replay.NewMemStore(w.clock, replay.Capacity{PerOwner: 10, PerScope: 10, Total: 10})
		if err != nil {
			t.Fatal(err)
		}
		o.Agent.Store = store
	})
	m := w.alice(t)
	w.refused(t, m, obs.ReasonReplay)
	w.clock.Advance(time.Minute)
	w.refused(t, m, obs.ReasonReplay)
	w.accepted(t, w.alice(t))
}

func TestKeyStates(t *testing.T) {
	w := newWorld(t, nil)
	w.accepted(t, w.alice(t))
	const nobody = "did:sage:ethereum:0x4444444444444444444444444444444444444444"
	w.refused(t, w.signAs(t, nobody, gatewaytest.Key(t, 4), httpsig.Params{}), obs.ReasonResolution)
	w.refused(t, w.signAs(t, didA, gatewaytest.Key(t, 4), httpsig.Params{}), obs.ReasonSignature)
	for name, c := range map[string]struct {
		change func(*did.Record)
		want   obs.Reason
	}{
		"inactive":              {func(r *did.Record) { r.IsActive = false }, obs.ReasonInactive},
		"revoked":               {func(r *did.Record) { r.Keys = nil }, obs.ReasonKeyNotEligible},
		"no proof":              {func(r *did.Record) { r.Keys[0].Signature = nil }, obs.ReasonKeyNotEligible},
		"the record of another": {func(r *did.Record) { r.DID = gatewaytest.DID(t, didC) }, obs.ReasonResolution},
	} {
		t.Run(name, func(t *testing.T) {
			w.registry.Add(t, didA, gatewaytest.Key(t, 1))
			w.registry.Edit(didA, c.change)
			w.clock.Advance(time.Minute + time.Second) // the cache forgets
			w.refused(t, w.alice(t), c.want)
		})
	}
}

// A revoked key is refused when the cached result has expired, and when the
// registry cannot be read then, the cached result does not come back
// (06 §3, E06-12).
func TestRevocationAndOutage(t *testing.T) {
	w := newWorld(t, nil)
	w.accepted(t, w.alice(t))
	w.registry.Add(t, didA, gatewaytest.Key(t, 9))
	w.clock.Advance(time.Minute + time.Second)
	w.refused(t, w.alice(t), obs.ReasonSignature)

	w.registry.Add(t, didA, gatewaytest.Key(t, 1))
	w.clock.Advance(time.Minute + time.Second)
	w.accepted(t, w.alice(t))
	w.registry.Fail(errors.New("node down"))
	w.accepted(t, w.alice(t))
	w.clock.Advance(time.Minute + time.Second)
	w.refused(t, w.alice(t), obs.ReasonResolution)
	w.refused(t, w.alice(t), obs.ReasonResolution)
}

// A table of trusted agents lets nobody else in, whatever the registry says.
func TestTrustedAgents(t *testing.T) {
	w := newWorld(t, func(w *world, o *verify.Options) {
		table := resolve.NewStatic()
		table.Add(gatewaytest.DID(t, didA), gatewaytest.Key(t, 1).Public())
		o.Agent.Resolver = table.Restrict(w.registry, did.Policy{Clock: w.clock, Settings: o.Agent.Settings})
	})
	w.accepted(t, w.alice(t))
	w.refused(t, w.signAs(t, didC, gatewaytest.Key(t, 3), httpsig.Params{}), obs.ReasonResolution)
	w.registry.Add(t, didA, gatewaytest.Key(t, 9))
	w.refused(t, w.signAs(t, didA, gatewaytest.Key(t, 9), httpsig.Params{}), obs.ReasonResolution)
}

// A signer can cover any header, also one that looks like that of the gateway
// to a server that does not tell "-" from "_".
func TestVerifiedDIDCannotBeChosen(t *testing.T) {
	w := newWorld(t, nil)
	var got http.Header
	w.upstream = func(_ http.ResponseWriter, r *http.Request) { got = r.Header }
	m := w.alice(t)
	names := []string{"x-sage-verified-did", "x_sage_verified_did", "x-sage_verified.did", "x-other"}
	quoted := ""
	for _, name := range names {
		m.header[name] = []string{didC}
		quoted += ` "` + name + `"`
	}
	replace(&m, "Signature-Input", ` "date"`, ` "date"`+quoted)
	request := httpsig.Request{Method: m.method, Target: w.target + m.path, Header: m.header, Body: []byte(m.body)}
	parsed, err := httpsig.Parse(m.header, "", core.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	base, err := httpsig.RequestBase(parsed, request)
	if err != nil {
		t.Fatal(err)
	}
	s, err := gatewaytest.Key(t, 1).Sign(ctx, crypto.PurposeHTTPRequest, base.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	m.header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(s.Bytes())+":")
	w.accepted(t, m)
	for name, values := range got {
		if slices.Contains(values, didC) && !strings.EqualFold(name, "x-other") {
			t.Errorf("the upstream got %s: %v", name, values)
		}
	}
	if !slices.Equal(got.Values(verify.HeaderVerifiedDID), []string{didA}) || got.Get("X-Other") != didC {
		t.Errorf("the upstream got %v", got)
	}
}

// What the log has about a refused request is the DID that it names, marked as
// unverified and escaped (00 §7.6).
func TestLog(t *testing.T) {
	var log bytes.Buffer
	settings := gatewaytest.Settings(t, obs.SlogTracer{Logger: slog.New(slog.NewJSONHandler(&log, nil))})
	w := newWorld(t, func(w *world, o *verify.Options) {
		o.Agent.Settings = settings
		o.Agent.Resolver = resolve.Traced(w.registry, settings)
	})
	nobody := "did:sage:ethereum:" + strings.Repeat("n", 230)
	m := w.signAs(t, nobody, gatewaytest.Key(t, 4), httpsig.Params{})
	nonce, _, _ := strings.Cut(strings.SplitN(m.header.Get("Signature-Input"), `;nonce="`, 2)[1], `"`)
	m.header.Set("Authorization", "Bearer token")
	if a := send(t, w.origin, m); a.status != http.StatusUnauthorized {
		t.Fatalf("status %d", a.status)
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 2 {
		t.Errorf("%d lines, want the cause and the refusal", len(lines))
	}
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		subject, _ := entry["subject"].(map[string]any)
		if subject["value"] != nobody || subject["unverified"] != true {
			t.Errorf("subject %v", subject)
		}
		delete(entry, "subject")
		rest := fmt.Sprint(entry)
		for _, input := range []string{"nnnn", "tool=echo", "/mcp", "jsonrpc", "token", nonce, m.header.Get("Signature")} {
			if strings.Contains(rest, input) {
				t.Errorf("the log has %q: %s", input, line)
			}
		}
	}
	if !strings.Contains(log.String(), gatewaytest.ErrNotListed.Error()) {
		t.Errorf("the log does not have the cause: %s", log.String())
	}
}

func TestBodyLimit(t *testing.T) {
	w := newWorld(t, func(w *world, o *verify.Options) {
		limits := core.DefaultLimits()
		limits.MaxDigestBodyBytes = int64(len(payload)) - 1
		var err error
		if o.Agent.Settings, err = core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithTracer(w.events), core.WithLimits(limits)); err != nil {
			t.Fatal(err)
		}
	})
	w.refused(t, w.alice(t), obs.ReasonTooLarge)
}

func TestOverTLS(t *testing.T) {
	w := newWorld(t, nil)
	srv := httptest.NewUnstartedServer(nil)
	origin := "https://" + srv.Listener.Addr().String()
	upstream := httptest.NewServer(http.HandlerFunc(w.upstream))
	defer upstream.Close()
	var err error
	if srv.Config.Handler, err = verify.ReverseProxy(parseURL(t, upstream.URL), verify.Options{Agent: w.agent, Origin: origin}); err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	if a := send(t, w.clientOf(t, origin, roots), message{method: http.MethodGet, path: "/"}); a.status != http.StatusOK || a.body != "ok" {
		t.Errorf("%+v, %+v", a, w.events.Take())
	}
	// The same gateway without TLS refuses everything.
	plain := httptest.NewServer(srv.Config.Handler)
	defer plain.Close()
	w.origin, w.target = plain.URL, origin
	w.refused(t, w.alice(t), obs.ReasonPlaintext)
}

// A stream without an end cannot be signed, because a signature covers the
// digest of the whole body. 405 tells an MCP client that there is none.
func TestStreams(t *testing.T) {
	w := newWorld(t, nil)
	ended := make(chan struct{})
	w.upstream = func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		_, _ = io.WriteString(rw, "data: 1\n\n")
		if r.Method == http.MethodGet {
			rw.(http.Flusher).Flush()
			<-r.Context().Done()
			close(ended)
		}
	}
	local := w.clientOf(t, w.origin, nil)
	if a := send(t, local, message{method: http.MethodGet, path: "/mcp"}); a.status != http.StatusMethodNotAllowed || a.body != "" {
		t.Errorf("%+v", a)
	}
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Error("the stream of the upstream is still open")
	}
	if a := send(t, local, message{method: http.MethodPost, path: "/mcp", body: "{}"}); a.status != http.StatusOK || a.body != "data: 1\n\n" {
		t.Errorf("a stream that ends: %+v", a)
	}
}

// What the upstream did not finish is never signed.
func TestUpstreamFailures(t *testing.T) {
	w := newWorld(t, nil)
	local := w.clientOf(t, w.origin, nil)
	get := message{method: http.MethodGet, path: "/"}
	w.upstream = func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(rw, "the first half")
	}
	m := w.alice(t)
	r, err := http.NewRequestWithContext(ctx, m.method, w.origin+m.path, strings.NewReader(m.body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header = m.header
	if resp, err := http.DefaultTransport.RoundTrip(r); err == nil {
		_ = resp.Body.Close()
		t.Errorf("a truncated answer: %d %v", resp.StatusCode, resp.Header)
	}
	if a := send(t, local, get); a.status != http.StatusBadGateway || a.body != "" {
		t.Errorf("a truncated answer: %+v", a)
	}
	w.events.Take()
	// No upstream at all is an answer of the gateway, which is signed.
	h, err := verify.ReverseProxy(parseURL(t, "http://127.0.0.1:1"), verify.Options{Agent: w.agent, Origin: w.origin, Plaintext: httpwire.PlaintextLoopback})
	if err != nil {
		t.Fatal(err)
	}
	w.server.Config.Handler = h
	a := send(t, w.origin, w.alice(t))
	if a.status != http.StatusBadGateway || a.body != "" || a.header.Get("Signature") == "" {
		t.Errorf("no upstream: %+v", a)
	}
	if ev := w.events.Take(); len(ev) != 1 || ev[0].Outcome != obs.OutcomeDiagnostic || !ev[0].Detail.Unverified() || !strings.Contains(ev[0].Detail.String(), "refused") {
		t.Errorf("events %+v", ev)
	}
}

func TestOptions(t *testing.T) {
	w := newWorld(t, nil)
	good := verify.Options{Agent: w.agent, Origin: "https://mcp.example.com"}
	if _, err := verify.Middleware(http.NotFoundHandler(), good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*verify.Options){
		"no agent":               func(o *verify.Options) { o.Agent = httpwire.Config{} },
		"no signing key":         func(o *verify.Options) { o.Agent.Signer = nil },
		"no resolver":            func(o *verify.Options) { o.Agent.Resolver = nil },
		"no origin":              func(o *verify.Options) { o.Origin = "" },
		"an origin without TLS":  func(o *verify.Options) { o.Origin = "http://mcp.example.com" },
		"an origin with a path":  func(o *verify.Options) { o.Origin += "/mcp" },
		"a header with a space":  func(o *verify.Options) { o.UnsignedHeaders = []string{"Accept "} },
		"an unknown plain value": func(o *verify.Options) { o.Plaintext = 9 },
	} {
		o := good
		change(&o)
		if h, err := verify.Middleware(http.NotFoundHandler(), o); err == nil || h != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
