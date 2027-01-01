// Package verify protects an HTTP service (typically an MCP server) with SAGE
// RFC 9421 signatures (sage-spec 03): a request reaches it only when its
// signature verifies, and every response is signed back to the caller. The
// checks are those of core/httpwire.
package verify

import (
	"errors"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"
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
}

// Middleware returns a handler that verifies each request, calls next and signs
// its response. Every failure before next is answered with the same 401; the
// reason goes to the tracer only. The request and the response are held in
// memory, so next cannot stream.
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
			setVerifiedDID(r.Header, request.Signer().String())
			next.ServeHTTP(w, r)
		}),
	})
	if err != nil {
		return nil, err
	}
	return e, nil
}

// setVerifiedDID makes agentDID the only value that the upstream can take for
// HeaderVerifiedDID. CGI and WSGI servers give a program one variable for all
// names that differ only in case or in "-", "_" and the like, and the signer of
// a request can cover any header.
func setVerifiedDID(h http.Header, agentDID string) {
	for name := range h {
		if variable(name) == variable(HeaderVerifiedDID) {
			delete(h, name)
		}
	}
	h.Set(HeaderVerifiedDID, agentDID)
}

func variable(header string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return c
		}
		return '_'
	}, strings.ToLower(header))
}

// errStream is returned for a stream that may have no end. A signature covers
// the digest of the whole body, so it could never be signed.
var errStream = errors.New("the upstream answered GET with an event stream, which cannot be signed")

// ReverseProxy returns a verifying reverse proxy in front of upstream. The
// signed responses cover the upstream's status, content-type and body and are
// bound to the request. An answer that the upstream did not finish is not sent.
func ReverseProxy(upstream *url.URL, o Options) (http.Handler, error) {
	return Middleware(&httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery // as it was signed
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
		},
		ModifyResponse: func(resp *http.Response) error {
			kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
			if kind == "text/event-stream" && resp.Request.Method == http.MethodGet {
				return errStream
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			o.Agent.Settings.Trace(r.Context(), obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageDeliver, Detail: obs.Unverified(err.Error())})
			if errors.Is(err, errStream) {
				w.Header().Set("Allow", http.MethodPost)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}, o)
}
