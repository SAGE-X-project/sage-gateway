// Package sign adds SAGE RFC 9421 signatures (sage-spec 03) to outbound HTTP
// requests and returns only responses that the peer signed for them. The
// signatures and the checks are those of core/httpwire.
package sign

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"

	"github.com/sage-x-project/sage-gateway/internal/eventlog"
	"github.com/sage-x-project/sage-gateway/internal/header"
)

// Options configure the forward proxy. Only UnsignedHeaders is optional.
type Options struct {
	// Agent is the agent that asks: its DID and its signing key, the resolver
	// for the key of the peer, and the clock, the limits, the tracer and the
	// store of nonces.
	Agent httpwire.Config
	// Peer is the agent that has to sign the responses.
	Peer did.DID
	// Connections opens the connections to the upstream.
	Connections *fetch.Client
	// UnsignedHeaders names the response headers that the client gets although
	// the signature does not cover them, such as "Mcp-Session-Id". All others
	// are removed.
	UnsignedHeaders []string
}

// ForwardProxy returns a handler that accepts unsigned requests from a
// local client, signs them and forwards them to upstream. Use it for clients
// that cannot sign themselves (an MCP client pointed at
// http://127.0.0.1:<port>/). Every program that reaches the handler can act as
// the agent, so it has to listen on a loopback address. A request that a web
// page in a browser can have made is refused with 403: its Host, and its Origin
// if there is one, must be localhost or a loopback address with the port of the
// listener.
//
// The signature does not cover Content-Encoding. A request with one is refused
// with 415, and a response with one is a failure.
//
// The client gets the response of the peer, or 502 without a body when there is
// none that the peer signed for this request (03 §4, E03-20). The reason goes to
// the tracer.
func ForwardProxy(upstream *url.URL, o Options) (http.Handler, error) {
	t, err := httpwire.NewTransport(o.Agent, o.Connections, httpwire.TransportOptions{
		Peer: o.Peer, UnsignedHeaders: append([]string{"Content-Encoding"}, o.UnsignedHeaders...), // for ModifyResponse
	})
	if err != nil {
		return nil, err
	}
	if err := o.Connections.CheckURL(upstream); err != nil {
		return nil, fmt.Errorf("the upstream needs https, or http to a loopback address: %w", err)
	}
	if _, err := httpsig.TargetFrom(upstream.Scheme+"://"+upstream.Host, &http.Request{RequestURI: "/"}); err != nil {
		return nil, fmt.Errorf("the upstream needs its host in lower case and no default port: %w", err)
	}
	report := func(r *http.Request, err error) {
		o.Agent.Settings.Trace(r.Context(), obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageDeliver, Detail: obs.Unverified(cause(err))})
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
			pr.Out.Header.Del("Accept-Encoding")
		},
		Transport: t,
		ModifyResponse: func(resp *http.Response) error {
			if header.Encoded(resp.Header) {
				return errEncoding
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(err, core.ErrAuthentication) { // the transport has reported those
				report(r, err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
		ErrorLog: eventlog.New(o.Agent.Settings, obs.StageDeliver),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := checkLocal(r); err != nil {
			report(r, err)
			http.Error(w, "sage-gateway takes requests to localhost or a loopback address only, and none of a web page", http.StatusForbidden)
			return
		}
		if header.Encoded(r.Header) {
			w.Header().Set("Accept-Encoding", "identity")
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		proxy.ServeHTTP(finalAnswer{w}, r)
	}), nil
}

var errEncoding = errors.New("the peer answered with a Content-Encoding, which its signature does not cover")

// finalAnswer drops the informational answers of the peer (1xx), which have no
// signature. A ReverseProxy passes them on before it has the signed one.
type finalAnswer struct{ http.ResponseWriter }

func (f finalAnswer) WriteHeader(status int) {
	if status >= http.StatusOK {
		f.ResponseWriter.WriteHeader(status)
	}
}

// Unwrap is for http.ResponseController.
func (f finalAnswer) Unwrap() http.ResponseWriter { return f.ResponseWriter }

// cause returns the text of err with what package fetch leaves out of it: why a
// connection failed.
func cause(err error) string {
	if inner := errors.Unwrap(err); inner != nil {
		return fmt.Sprintf("%v: %v", err, inner)
	}
	return err.Error()
}
