// Package resolve finds the key that verifies the RFC 9421 signatures of an
// agent. It comes from the one registry that the operator configured, with a
// cache in front of it (sage-spec 06 §2 and §3). A table of trusted agents can
// narrow what the registry says, but never takes its place.
package resolve

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"
)

// ErrUnknownDID is returned for an agent that is not in the table of trusted
// agents.
var ErrUnknownDID = errors.New("the agent is not in the table of trusted agents")

// ErrKey is returned when the registry has another signing key for an agent than
// the one that was expected.
var ErrKey = errors.New("the registry has another signing key for the agent")

// ParseDID parses s. Its error says what is wrong with s, which the error of the
// core leaves out because a peer could see it.
func ParseDID(s string) (did.DID, error) {
	d, err := did.Parse(s)
	if err != nil {
		return did.DID{}, fmt.Errorf("DID %q: %s", s, cause(err))
	}
	return d, nil
}

// cause returns what err says to the operator.
func cause(err error) string {
	var r *core.Rejection
	if errors.As(err, &r) {
		return r.Detail().String()
	}
	return err.Error()
}

// Static is a table of trusted agents and their keys.
type Static struct {
	mu   sync.RWMutex
	keys map[string]crypto.PublicKey // by DID.String()
}

// NewStatic returns an empty table.
func NewStatic() *Static { return &Static{keys: map[string]crypto.PublicKey{}} }

// ParseStatic parses "did=hexkey;did=hexkey" as accepted by
// SAGE_TRUSTED_AGENTS. A 32-byte key is Ed25519; a 33- or 65-byte key is
// a compressed or uncompressed secp256k1 point.
func ParseStatic(spec string) (*Static, error) {
	s := NewStatic()
	for _, entry := range strings.Split(spec, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		agentDID, keyHex, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("trusted agent entry %q: expected did=hexkey", entry)
		}
		d, err := ParseDID(strings.TrimSpace(agentDID))
		if err != nil {
			return nil, fmt.Errorf("trusted agent: %w", err)
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(keyHex), "0x"))
		if err != nil {
			return nil, fmt.Errorf("trusted agent %s: %w", d, err)
		}
		pub, err := publicKeyFromBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("trusted agent %s: %w", d, err)
		}
		if _, twice := s.key(d); twice {
			return nil, fmt.Errorf("trusted agent %s: named twice", d)
		}
		s.Add(d, pub)
	}
	return s, nil
}

func publicKeyFromBytes(raw []byte) (crypto.PublicKey, error) {
	alg := crypto.AlgES256K
	switch len(raw) {
	case 32:
		alg = crypto.AlgEd25519
	case 33, 65:
	default:
		return nil, fmt.Errorf("unsupported public key length %d (32 Ed25519, 33 or 65 secp256k1)", len(raw))
	}
	pub, err := crypto.ParsePublicKey(alg, raw)
	if err != nil {
		return nil, fmt.Errorf("not a public key: %s", cause(err))
	}
	return pub, nil
}

// Add registers a key for a DID.
func (s *Static) Add(agentDID did.DID, pub crypto.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[agentDID.String()] = pub
}

// Len returns the number of entries.
func (s *Static) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.keys)
}

// Has reports whether the table has an entry for d.
func (s *Static) Has(d did.DID) bool {
	_, ok := s.key(d)
	return ok
}

func (s *Static) key(d did.DID) (crypto.PublicKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pub, ok := s.keys[d.String()]
	return pub, ok
}

// Restrict returns a resolver that asks next, but only for the agents in the
// table, and only accepts an agent whose signing key in the registry is the one
// in the table. It asks nothing for any other DID, so strangers cannot make it
// read the registry.
func (s *Static) Restrict(next did.KeyResolver, p did.Policy) did.KeyResolver {
	return restricted{table: s, next: next, policy: p}
}

type restricted struct {
	table  *Static
	next   did.KeyResolver
	policy did.Policy
}

func (r restricted) Resolve(ctx context.Context, d did.DID) (did.Record, did.Observation, error) {
	want, ok := r.table.key(d)
	if !ok {
		return did.Record{}, did.Observation{}, ErrUnknownDID
	}
	return resolveKey(ctx, r.next, r.policy, d, want)
}

// CheckKey returns an error unless a verifier that asks r takes pub as the
// signing key of d. An agent for which it fails is refused by every peer.
func CheckKey(ctx context.Context, r did.KeyResolver, p did.Policy, d did.DID, pub crypto.PublicKey) error {
	_, _, err := resolveKey(ctx, r, p, d, pub)
	return err
}

// resolveKey returns the record of d if its signing key by 06 §3.1 is want.
func resolveKey(ctx context.Context, r did.KeyResolver, p did.Policy, d did.DID, want crypto.PublicKey) (did.Record, did.Observation, error) {
	rec, o, err := r.Resolve(ctx, d)
	if err != nil {
		return did.Record{}, did.Observation{}, err
	}
	agent, err := did.Evaluate(ctx, d, rec, o, p)
	if err != nil {
		return did.Record{}, did.Observation{}, fmt.Errorf("the record in the registry is not accepted: %s", cause(err))
	}
	if !agent.SigningKey().PublicKey().Equal(want) {
		return did.Record{}, did.Observation{}, ErrKey
	}
	return rec, o, nil
}

// cacheEntries bounds the cache. An entry has at most about 23 KiB and the keys
// of the agent.
const cacheEntries = 1000

// NewCached returns a cache in front of next. It serves a result for at most
// MaxResolutionAge of s, which cannot be over 300 seconds (06 §3, E06-12). When
// next fails there is no result, and a failure is not kept: whoever lets
// strangers in limits their rate.
func NewCached(next did.KeyResolver, c clock.Clock, s core.Settings) (did.KeyResolver, error) {
	cached, err := did.NewCachingResolver(c, s, next, cacheEntries)
	if err != nil {
		return nil, err
	}
	return cached, nil
}

// NewDID returns a resolver for the registry and the nodes of c, with a cache in
// front of it. It knows no other registry and has no default for any part of c.
func NewDID(c ethereum.Config, s core.Settings) (did.KeyResolver, error) {
	registry, err := ethereum.NewResolver(c)
	if err != nil {
		return nil, err
	}
	return NewCached(registry, c.Clock, s)
}

// Traced reports every failed lookup of next to the tracer of s with its cause.
// The core reports only that the resolver failed.
func Traced(next did.KeyResolver, s core.Settings) did.KeyResolver {
	return traced{next: next, settings: s}
}

type traced struct {
	next     did.KeyResolver
	settings core.Settings
}

func (r traced) Resolve(ctx context.Context, d did.DID) (did.Record, did.Observation, error) {
	rec, o, err := r.next.Resolve(ctx, d)
	if err != nil {
		r.settings.Trace(ctx, obs.Event{
			Outcome: obs.OutcomeDiagnostic, Stage: obs.StageResolve,
			Subject: obs.Unverified(d.AsSent()), Detail: obs.Known(cause(err)),
		})
	}
	return rec, o, err
}
