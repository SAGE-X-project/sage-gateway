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
// http://127.0.0.1:<port>/). Whoever reaches the handler can act as the agent.
//
// The client gets the response of the peer, or 502 without a body when there is
// none that the peer signed for this request (03 §4, E03-20). The reason goes to
// the tracer.
func ForwardProxy(upstream *url.URL, o Options) (http.Handler, error) {
	t, err := httpwire.NewTransport(o.Agent, o.Connections, httpwire.TransportOptions{Peer: o.Peer, UnsignedHeaders: o.UnsignedHeaders})
	if err != nil {
		return nil, err
	}
	if err := o.Connections.CheckURL(upstream); err != nil {
		return nil, fmt.Errorf("the upstream needs https, or http to a loopback address: %w", err)
	}
	if _, err := httpsig.TargetFrom(upstream.Scheme+"://"+upstream.Host, &http.Request{RequestURI: "/"}); err != nil {
		return nil, fmt.Errorf("the upstream needs its host in lower case and no default port: %w", err)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
		},
		Transport: t,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(err, core.ErrAuthentication) { // the transport has reported those
				o.Agent.Settings.Trace(r.Context(), obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageDeliver, Detail: obs.Unverified(cause(err))})
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}, nil
}

// cause returns the text of err with what package fetch leaves out of it: why a
// connection failed.
func cause(err error) string {
	if inner := errors.Unwrap(err); inner != nil {
		return fmt.Sprintf("%v: %v", err, inner)
	}
	return err.Error()
}
