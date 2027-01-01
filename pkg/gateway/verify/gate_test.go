package verify_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"

	"github.com/sage-x-project/sage-gateway/internal/gatewaytest"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/verify"
)

// begin sends m with the announced length of its body, but no body.
func (w *world) begin(t *testing.T, m message, length int) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(w.origin, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n", m.method, m.path, length)
	for name, values := range m.header {
		for _, v := range values {
			fmt.Fprintf(&b, "%s: %s\r\n", name, v)
		}
	}
	if _, err := io.WriteString(c, b.String()+"\r\n"); err != nil {
		t.Fatal(err)
	}
	return c
}

// large gives m a body of n bytes.
func (w *world) large(t *testing.T, n int) message {
	t.Helper()
	m := w.alice(t)
	m.body = strings.Repeat("a", n)
	m.header.Set("Content-Digest", httpsig.ContentDigest([]byte(m.body)))
	return w.resign(t, m)
}

func limits(t *testing.T, o *verify.Options, events *gatewaytest.Events, maxBody int64) {
	t.Helper()
	l := core.DefaultLimits()
	l.MaxDigestBodyBytes = maxBody
	s, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithTracer(events), core.WithLimits(l))
	if err != nil {
		t.Fatal(err)
	}
	o.Agent.Settings = s
}

// With a table of trusted agents any other one gets its answer before it has
// sent a body, and it is the answer to every refused request.
func TestUntrustedAgent(t *testing.T) {
	w := newWorld(t, func(_ *world, o *verify.Options) {
		o.Trusted = func(d did.DID) bool { return d.String() == didA }
	})
	w.accepted(t, w.alice(t))
	w.registry.Reads()
	carol := w.signAs(t, didC, gatewaytest.Key(t, 3), httpsig.Params{})
	got, err := io.ReadAll(w.begin(t, carol, 16<<20))
	if err != nil {
		t.Fatal(err)
	}
	ev := w.events.Take()
	if len(ev) != 1 || ev[0].Reason != obs.ReasonResolution || ev[0].Subject.String() != didC || !ev[0].Subject.Unverified() {
		t.Errorf("events %+v", ev)
	}
	if n := w.registry.Reads(); n != 0 {
		t.Errorf("%d reads of the registry", n)
	}
	carol.header.Del("Signature")
	unsigned, err := io.ReadAll(w.begin(t, carol, 16<<20))
	if err != nil {
		t.Fatal(err)
	}
	lines := func(b []byte) []string { // without the date
		all := strings.Split(string(b), "\r\n")
		return slices.DeleteFunc(all, func(l string) bool { return strings.HasPrefix(l, "Date:") })
	}
	if !strings.HasPrefix(string(got), "HTTP/1.1 401 ") || !slices.Equal(lines(got), lines(unsigned)) {
		t.Errorf("an agent that is not trusted got %q, an unsigned request %q", got, unsigned)
	}
}

// A keyid that names no agent is refused before the body too, also without a
// table: whoever holds a connection open gets its answer at once.
func TestKeyIDBeforeTheBody(t *testing.T) {
	w := newWorld(t, nil)
	for input, reason := range map[string]obs.Reason{
		`sig1=("@method")`:                           obs.ReasonParameters,
		`sig1=("@method");keyid=""`:                  obs.ReasonIdentifier,
		`sig1=("@method");keyid="did:web:a.example"`: obs.ReasonIdentifier,
	} {
		m := w.alice(t)
		m.header.Set("Signature-Input", input)
		c := w.begin(t, m, 16<<20)
		if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(c); err != nil || !strings.HasPrefix(string(got), "HTTP/1.1 401 ") {
			t.Errorf("%s: %q, %v", input, got, err)
		}
		if got := w.events.Rejections(); !slices.Equal(got, []obs.Reason{reason}) {
			t.Errorf("%s: %v", input, got)
		}
	}
}

const didNobody = "did:sage:ethereum:0x4444444444444444444444444444444444444444"

// fill lets strangers use up the room for bodies, as far as a body of 1 MiB does
// not fit any more. They stay until their connections are closed.
func (w *world) fill(t *testing.T, maxBody int) []net.Conn {
	t.Helper()
	nobody := w.signAs(t, didNobody, gatewaytest.Key(t, 4), httpsig.Params{})
	var strangers []net.Conn
	for range 8 {
		c := w.begin(t, nobody, maxBody)
		if _, err := c.Write(make([]byte, maxBody-1)); err != nil {
			t.Fatal(err)
		}
		strangers = append(strangers, c)
	}
	// A large request before the gateway has read all of it would compete with
	// them for the room, and the one that gives up first could be a stranger.
	for range 1000 {
		if verify.RoomTaken(w.server.Config.Handler) == len(strangers)*verify.RoomOf(maxBody-1) {
			return strangers
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("there is still room")
	return nil
}

// The bodies of strangers are in memory before their signature is checked. They
// have a common limit. When they reach it, small requests still pass, and a large
// one gets the answer to every refused request (E03-17). The log has the reason.
func TestBodiesAtOnce(t *testing.T) {
	const maxBody = 2 << 20
	w := newWorld(t, func(w *world, o *verify.Options) { limits(t, o, w.events, maxBody) })
	strangers := w.fill(t, maxBody)
	m := w.large(t, 1<<20)
	a := send(t, w.origin, m)
	ev := w.events.Take()
	if a.status != http.StatusUnauthorized || a.header.Get("Retry-After") != "" || a.body != "authentication failed" {
		t.Errorf("a large request: %+v", a)
	}
	if len(ev) != 1 || ev[0].Reason != obs.ReasonTooLarge || !strings.Contains(ev[0].Detail.String(), "no room") {
		t.Errorf("events %+v", ev)
	}
	w.accepted(t, w.alice(t))
	for _, c := range strangers {
		_ = c.Close()
	}
	for range 50 { // with the same signature
		if a = send(t, w.origin, m); a.status == http.StatusOK {
			return
		}
	}
	t.Errorf("the large request after the strangers left: %+v", a)
}

// A stranger cannot reserve much more room than it has sent bytes for.
func TestBodiesThatStop(t *testing.T) {
	const maxBody = 2 << 20
	w := newWorld(t, func(w *world, o *verify.Options) { limits(t, o, w.events, maxBody) })
	nobody := w.signAs(t, didNobody, gatewaytest.Key(t, 4), httpsig.Params{})
	for range 32 {
		if _, err := w.begin(t, nobody, maxBody).Write(make([]byte, 64<<10)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond) // until the gateway waits for the rest
	w.accepted(t, w.large(t, 1<<20))
}

// Not a byte of the answer before the handler says which check failed (E03-17).
func TestOneAnswer(t *testing.T) {
	const maxBody = 2 << 20
	w := newWorld(t, func(w *world, o *verify.Options) {
		limits(t, o, w.events, maxBody)
		o.Trusted = func(d did.DID) bool { return d.String() != didC }
	})
	raw := func(m message, length int) string {
		t.Helper()
		c := w.begin(t, m, length)
		if _, err := io.WriteString(c, m.body); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.SplitAfter(string(got), "\r\n")
		return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, "Date:") }), "")
	}
	const want = "HTTP/1.1 401 Unauthorized\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n" +
		"Www-Authenticate: Signature realm=\"sage-gateway\"\r\nContent-Length: 21\r\n\r\nauthentication failed"
	replayed := w.alice(t)
	w.accepted(t, replayed)
	change := func(name, value string) message {
		m := w.alice(t)
		m.header.Set(name, value)
		return m
	}
	short := w.alice(t)
	short.body = payload[1:]
	for name, c := range map[string]struct {
		m      message
		length int
		reason obs.Reason
	}{
		"malformed":     {change("Signature", "x"), len(payload), obs.ReasonMalformed},
		"no keyid":      {change("Signature-Input", `sig1=("@method")`), len(payload), obs.ReasonParameters},
		"not trusted":   {w.signAs(t, didC, gatewaytest.Key(t, 3), httpsig.Params{}), len(payload), obs.ReasonResolution},
		"not covered":   {change("Content-Encoding", "gzip"), len(payload), obs.ReasonCoverage},
		"too large":     {w.alice(t), maxBody + 1, obs.ReasonTooLarge},
		"unknown agent": {w.signAs(t, didNobody, gatewaytest.Key(t, 4), httpsig.Params{}), len(payload), obs.ReasonResolution},
		"another key":   {w.signAs(t, didA, gatewaytest.Key(t, 4), httpsig.Params{}), len(payload), obs.ReasonSignature},
		"another body":  {short, len(payload) - 1, obs.ReasonDigest},
		"replayed":      {replayed, len(payload), obs.ReasonReplay},
	} {
		if got := raw(c.m, c.length); got != want {
			t.Errorf("%s: %q", name, got)
		}
		if got := w.events.Rejections(); !slices.Equal(got, []obs.Reason{c.reason}) {
			t.Errorf("%s: %v", name, got)
		}
	}
	m := w.large(t, 1<<20)
	w.fill(t, maxBody)
	m.body = m.body[:600<<10] // more than there is room for; the answer comes before the rest
	if got := raw(m, 1<<20); got != want {
		t.Errorf("no room: %q", got)
	}
}

// The time for the upstream counts from when the request came, also when its body
// takes long.
func TestTimeoutFromArrival(t *testing.T) {
	w := newWorld(t, func(_ *world, o *verify.Options) { o.Timeout = 300 * time.Millisecond })
	m := w.alice(t)
	c := w.begin(t, m, len(m.body))
	time.Sleep(600 * time.Millisecond)
	if _, err := io.WriteString(c, m.body); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if n := w.calls.Load(); resp.StatusCode != http.StatusGatewayTimeout || resp.Header.Get("Signature") == "" || n != 0 {
		t.Errorf("%d %v, %d calls of the upstream", resp.StatusCode, resp.Header, n)
	}
}

// The answers of the upstream have a limit of their own, and each gives its room
// back.
func TestAnswersAtOnce(t *testing.T) {
	const maxBody = 1 << 20
	w := newWorld(t, func(w *world, o *verify.Options) { limits(t, o, w.events, maxBody) })
	large := strings.Repeat("a", maxBody)
	w.upstream = func(rw http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(rw, large) }
	for range 10 { // more than there is room for at once
		if a := send(t, w.origin, w.alice(t)); a.status != http.StatusOK || a.body != large {
			t.Fatalf("one after the other: %d, %d bytes", a.status, len(a.body))
		}
	}
	w.events.Take()
	first, hold := make(chan struct{}, 20), make(chan struct{})
	w.upstream = func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, large[:maxBody-1])
		rw.(http.Flusher).Flush()
		first <- struct{}{}
		<-hold
		_, _ = io.WriteString(rw, "a")
	}
	statuses := make(chan answer, 9)
	for range 9 {
		m := w.alice(t)
		go func() { statuses <- send(t, w.origin, m) }()
	}
	for range 9 {
		<-first
	}
	a := <-statuses // the one without room; the others wait for their last byte
	close(hold)
	if a.status != http.StatusServiceUnavailable || a.header.Get("Retry-After") == "" || a.header.Get("Signature") == "" || a.body != "" {
		t.Errorf("without room: %d %v", a.status, a.header)
	}
	if d := w.diagnostic(t); !strings.Contains(d, "at their limit") {
		t.Error(d)
	}
	for range 8 {
		if a := <-statuses; a.status != http.StatusOK || a.body != large {
			t.Errorf("with room: %d, %d bytes", a.status, len(a.body))
		}
	}
}

// An upstream that does not end its answer does not hold the request.
func TestTimeout(t *testing.T) {
	w := newWorld(t, func(_ *world, o *verify.Options) { o.Timeout = 300 * time.Millisecond })
	for name, begin := range map[string]func(http.ResponseWriter){
		"no answer": func(http.ResponseWriter) {},
		"no end": func(rw http.ResponseWriter) {
			_, _ = io.WriteString(rw, "the first half")
			rw.(http.Flusher).Flush()
		},
	} {
		t.Run(name, func(t *testing.T) {
			ended := make(chan struct{})
			w.upstream = func(rw http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				begin(rw)
				<-r.Context().Done()
				close(ended)
			}
			w.signed(t, w.alice(t), http.StatusGatewayTimeout)
			if d := w.diagnostic(t); !strings.Contains(d, "deadline") {
				t.Error(d)
			}
			select {
			case <-ended:
			case <-time.After(10 * time.Second):
				t.Error("the request to the upstream goes on")
			}
		})
	}
}
