package verify_test

import (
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

// The bodies of strangers are in memory before their signature is checked. They
// have a common limit. When they reach it, small requests still pass and large
// ones are told to come again, which they can with the same signature.
func TestBodiesAtOnce(t *testing.T) {
	const maxBody = 2 << 20
	w := newWorld(t, func(w *world, o *verify.Options) { limits(t, o, w.events, maxBody) })
	nobody := w.signAs(t, "did:sage:ethereum:0x4444444444444444444444444444444444444444", gatewaytest.Key(t, 4), httpsig.Params{})
	var strangers []net.Conn
	for range 8 {
		c := w.begin(t, nobody, maxBody)
		if _, err := c.Write(make([]byte, maxBody-1)); err != nil {
			t.Fatal(err)
		}
		strangers = append(strangers, c)
	}
	var m message
	var a answer
	for range 50 { // until the gateway has read what they sent
		m = w.large(t, 1<<20)
		if a = send(t, w.origin, m); a.status != http.StatusOK {
			break
		}
	}
	if a.status != http.StatusServiceUnavailable || a.header.Get("Retry-After") == "" || a.header.Get("WWW-Authenticate") != "" || a.body != "" {
		t.Fatalf("a large request: %+v", a)
	}
	ev := w.events.Take()
	for what, ok := range map[string]func(obs.Event) bool{
		"the reason": func(e obs.Event) bool { return e.Reason == obs.ReasonTooLarge },
		"the answer": func(e obs.Event) bool {
			return e.Outcome == obs.OutcomeDiagnostic && strings.Contains(e.Detail.String(), "503")
		},
	} {
		if !slices.ContainsFunc(ev, ok) {
			t.Errorf("no event has %s: %+v", what, ev)
		}
	}
	w.calls.Store(0)
	w.accepted(t, w.alice(t))
	for _, c := range strangers {
		_ = c.Close()
	}
	for range 50 {
		if a = send(t, w.origin, m); a.status != http.StatusServiceUnavailable {
			break
		}
	}
	if a.status != http.StatusOK {
		t.Errorf("the large request after the strangers left: %+v", a)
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
