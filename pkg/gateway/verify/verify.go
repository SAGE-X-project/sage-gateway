// Package verify protects an HTTP service (typically an MCP server) with SAGE
// RFC 9421 signatures (sage-spec 03): a request reaches it only when its
// signature verifies, and every response is signed back to the caller. The
// checks are those of core/httpwire.
package verify

import (
	"net/http"
	"time"

	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpwire"
)

// HeaderVerifiedDID is set on requests handed to the upstream so it can
// authorise by agent identity without re-verifying the signature. It has the
// canonical form of the DID.
const HeaderVerifiedDID = "X-SAGE-Verified-DID"

// challenge is the WWW-Authenticate value of every 401 answer.
const challenge = `Signature realm="sage-gateway"`

// Options configure the middleware.
type Options struct {
	// Agent is the agent that answers: its DID and its signing key, the
	// resolver for the keys of callers, and the clock, the limits, the tracer
	// and the store of nonces. Every field is required.
	Agent httpwire.Config
	// Origin is the scheme and authority under which callers reach the
	// gateway, such as "https://mcp.example.com:8443". Their signatures
	// cover it (03 §2).
	Origin string
	// Plaintext says which requests without TLS are taken; zero is none.
	Plaintext httpwire.Plaintext
	// UnsignedHeaders names the request headers that the upstream gets
	// although the signature does not cover them, such as "Accept". All
	// others are removed.
	UnsignedHeaders []string
	// Trusted, if it is set, says which agents are let in. A request of
	// another one is refused before its body is read. Whether the key is the
	// right one is up to the Resolver of Agent.
	Trusted func(did.DID) bool
	// Timeout is how long ReverseProxy waits for the whole answer of the
	// upstream, counted from when the request came; zero is DefaultTimeout. The
	// WriteTimeout of the http.Server has to be longer.
	Timeout time.Duration
}

// Middleware returns a handler that verifies each request, calls next and signs
// its response. Every failure before next is answered with the same 401; the
// reason goes to the tracer only. The request and the response are held in
// memory, so next cannot stream. When the requests of that moment leave no room
// for a body, the answer is 503 with Retry-After.
//
// The number of connections is up to the http.Server.
func Middleware(next http.Handler, o Options) (http.Handler, error) {
	e, err := httpwire.NewEndpoint(o.Agent, httpwire.EndpointOptions{
		Origin:          o.Origin,
		Plaintext:       o.Plaintext,
		Challenge:       challenge,
		UnsignedHeaders: o.UnsignedHeaders,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			request, ok := httpwire.RequestFrom(r.Context())
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			removeHopByHop(r.Header)
			setVerifiedDID(r.Header, request.Signer().String())
			next.ServeHTTP(w, r)
		}),
	})
	if err != nil {
		return nil, err
	}
	limit := o.Agent.Settings.Limits().MaxDigestBodyBytes
	return &gate{endpoint: e, settings: o.Agent.Settings, trusted: o.Trusted, requests: newBudget(limit), answers: newBudget(limit)}, nil
}
