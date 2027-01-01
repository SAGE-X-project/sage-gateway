package verify

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/obs"
)

// gate stands before the endpoint of the core, which reads a whole body before
// it knows who sent it. The gate limits what that takes, and refuses what the
// headers alone show to be wrong.
type gate struct {
	endpoint          http.Handler
	settings          core.Settings
	trusted           func(did.DID) bool
	requests, answers budget
}

// exchange is what the gate and the handler behind the endpoint share.
type exchange struct {
	arrived time.Time
	answers budget
	answer  *heldBody // of the upstream, if there is one
}

type exchangeKey struct{}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := g.check(r); err != nil {
		_ = httpsig.WriteAuthenticationFailure(w, challenge) // an error means that the peer is gone
		return
	}
	x := &exchange{arrived: time.Now(), answers: g.answers}
	body := g.requests.hold(ctx, r.Body)
	defer func() {
		body.release()
		if x.answer != nil {
			x.answer.release()
		}
	}()
	r = r.WithContext(context.WithValue(ctx, exchangeKey{}, x))
	r.Body = body
	g.endpoint.ServeHTTP(&busyAnswer{ResponseWriter: w, body: body}, r)
	if body.full {
		g.settings.Trace(ctx, obs.Event{Outcome: obs.OutcomeDiagnostic, Stage: obs.StageRead, Detail: obs.Known(errBudget.Error() + "; answered with 503")})
	}
}

// check refuses a request before its body is read. It leaves one that the
// endpoint refuses by its headers to the endpoint, which also reports it.
func (g *gate) check(r *http.Request) error {
	sig, err := httpsig.Parse(r.Header, "", g.settings.Limits())
	if err != nil {
		return nil
	}
	keyid, ok := sig.KeyID()
	if !ok {
		return g.refuse(r.Context(), keyid, obs.ReasonParameters, "the signature has no keyid")
	}
	ref, err := did.ParseKeyRef(keyid)
	if err != nil {
		return g.refuse(r.Context(), keyid, obs.ReasonIdentifier, "keyid is not a did:sage DID")
	}
	if g.trusted != nil && !g.trusted(ref.DID()) {
		return g.refuse(r.Context(), keyid, obs.ReasonResolution, "the agent is not in the table of trusted agents")
	}
	covered := slices.ContainsFunc(sig.Components(), func(c httpsig.Component) bool { return c.Name() == "content-encoding" })
	if _, encoded := r.Header["Content-Encoding"]; encoded && !covered {
		return g.refuse(r.Context(), keyid, obs.ReasonCoverage, "the signature does not cover Content-Encoding")
	}
	return nil
}

// refuse reports the refusal as the core does.
func (g *gate) refuse(ctx context.Context, keyid string, reason obs.Reason, detail string) error {
	err := core.Reject(reason, obs.Known(detail))
	var rejection *core.Rejection
	if errors.As(err, &rejection) {
		e := rejection.Event(g.settings.Spec())
		e.Subject = obs.Unverified(keyid)
		g.settings.Trace(ctx, e)
	}
	return err
}

// busyAnswer makes a 503 of the 401 that the endpoint answers when it cannot
// read a body for which there is no room. Nothing is wrong with the request.
type busyAnswer struct {
	http.ResponseWriter
	body *heldBody
}

func (b *busyAnswer) WriteHeader(status int) {
	if b.body.full {
		h := b.Header()
		clear(h)
		h.Set("Retry-After", retryAfter)
		h.Set("Cache-Control", "no-store")
		h.Set("Connection", "close")
		status = http.StatusServiceUnavailable
	}
	b.ResponseWriter.WriteHeader(status)
}

func (b *busyAnswer) Write(p []byte) (int, error) {
	if b.body.full {
		return len(p), nil
	}
	return b.ResponseWriter.Write(p)
}

// setVerifiedDID makes agentDID the only value that the upstream can take for
// HeaderVerifiedDID, and leaves no second spelling of X-SAGE-DID. CGI and WSGI
// servers give a program one variable for all names that differ only in case or
// in "-", "_" and the like, and the signer of a request can cover any header.
func setVerifiedDID(h http.Header, agentDID string) {
	for name := range h {
		switch v := variable(name); {
		case v == variable(HeaderVerifiedDID),
			v == variable(httpsig.FieldSAGEDID) && name != http.CanonicalHeaderKey(httpsig.FieldSAGEDID):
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

// hopByHop names the headers about the connection to the gateway (RFC 9110,
// section 7.6.1). Connection names others that a proxy removes, and a sender
// must not choose what the upstream does not get.
var hopByHop = []string{
	"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopByHop(h http.Header) {
	for _, name := range hopByHop {
		h.Del(name)
	}
}
