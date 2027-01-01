package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"

	"github.com/sage-x-project/sage-gateway/internal/eventlog"
	"github.com/sage-x-project/sage-gateway/internal/header"
)

// DefaultTimeout is the time for an exchange with the upstream.
const DefaultTimeout = 100 * time.Second

// retryAfter is the Retry-After value, in seconds, when there is no room for the
// answer of the upstream.
const retryAfter = "5"

// Why an answer of the upstream is not used.
var (
	// errStream: a stream may have no end. A signature covers the digest of the
	// whole body, so it could never be signed.
	errStream   = errors.New("the upstream answered GET with an event stream, which cannot be signed")
	errSwitch   = errors.New("the upstream switched protocols")
	errEncoding = errors.New("the upstream answered with a Content-Encoding, which no signature covers")
	errTooLarge = errors.New("the answer of the upstream is over the limit")
)

// ReverseProxy returns a verifying reverse proxy in front of upstream, which
// needs http or https. The signed responses cover the upstream's status,
// content-type and body and are bound to the request. An answer that the
// upstream did not finish in time, or that cannot be signed, becomes a signed
// error without a body; the tracer gets the reason.
func ReverseProxy(upstream *url.URL, o Options) (http.Handler, error) {
	if upstream.Scheme != "http" && upstream.Scheme != "https" || upstream.Host == "" || upstream.User != nil {
		return nil, errors.New("the upstream needs http or https and a host, and no user or password")
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	limit := o.Agent.Settings.Limits().MaxDigestBodyBytes
	report := func(ctx context.Context, err error) {
		o.Agent.Settings.Trace(ctx, obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageDeliver, Detail: obs.Unverified(err.Error())})
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery // as it was signed
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
			pr.Out.Header.Del("Accept-Encoding") // the transport asks for gzip and unpacks it
			if request, ok := httpwire.RequestFrom(pr.In.Context()); ok {
				setVerifiedDID(pr.Out.Header, request.Signer().String()) // after everything that removes headers
			}
		},
		Transport:      newTransport(),
		ModifyResponse: func(resp *http.Response) error { return holdAnswer(resp, limit) },
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			report(r.Context(), err)
			writeError(w, err)
		},
		ErrorLog: eventlog.New(o.Agent.Settings, obs.StageDeliver),
	}
	return Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x, ok := r.Context().Value(exchangeKey{}).(*exchange)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if climbs(r.URL.Path) {
			report(r.Context(), fmt.Errorf("the path %q has a .. segment", r.URL.Path))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), x.arrived.Add(timeout))
		defer cancel()
		proxy.ServeHTTP(w, r.WithContext(ctx))
	}), o)
}

// newTransport returns a transport that goes to the upstream only, whatever the
// environment says about proxies.
func newTransport() *http.Transport {
	return &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}

// writeError answers for an upstream without a usable answer.
func writeError(w http.ResponseWriter, err error) {
	status := http.StatusBadGateway
	switch {
	case errors.Is(err, errStream): // tells an MCP client that the server has none
		w.Header().Set("Allow", http.MethodPost)
		status = http.StatusMethodNotAllowed
	case errors.Is(err, errBudget):
		w.Header().Set("Retry-After", retryAfter)
		status = http.StatusServiceUnavailable
	case errors.Is(err, context.DeadlineExceeded):
		status = http.StatusGatewayTimeout
	}
	w.WriteHeader(status)
}

// holdAnswer reads the whole answer of the upstream, before anything of it is
// passed on.
func holdAnswer(resp *http.Response, limit int64) error {
	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch {
	case resp.StatusCode == http.StatusSwitchingProtocols:
		return errSwitch
	case kind == "text/event-stream" && resp.Request.Method == http.MethodGet:
		return errStream
	case header.Encoded(resp.Header):
		return errEncoding
	}
	ctx := resp.Request.Context()
	x, ok := ctx.Value(exchangeKey{}).(*exchange)
	if !ok {
		return errors.New("no exchange")
	}
	x.answer = x.answers.hold(ctx, resp.Body, errBudget)
	data, err := io.ReadAll(io.LimitReader(x.answer, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errTooLarge
	}
	if err != nil {
		return fmt.Errorf("read the answer of the upstream: %w", err)
	}
	_ = resp.Body.Close() // all of it has been read
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return nil
}

// climbs reports whether path, which is decoded, has a segment that some server
// takes for "..": also one behind a backslash or with a parameter.
func climbs(path string) bool {
	for segment := range strings.FieldsFuncSeq(path, func(c rune) bool { return c == '/' || c == '\\' }) {
		if name, _, _ := strings.Cut(segment, ";"); name == ".." {
			return true
		}
	}
	return false
}
