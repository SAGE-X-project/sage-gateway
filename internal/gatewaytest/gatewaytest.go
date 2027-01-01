// Package gatewaytest has agents and a registry in memory for the tests of the
// gateway.
package gatewaytest

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/replay"
	"github.com/sage-x-project/sage/core/secret"
)

// The agents of the tests.
const (
	Alice = "did:sage:ethereum:0x1111111111111111111111111111111111111111"
	Bob   = "did:sage:ethereum:0x2222222222222222222222222222222222222222"
	Carol = "did:sage:ethereum:0x3333333333333333333333333333333333333333"
)

// ErrNotListed is what a Registry answers for a DID that it does not have.
var ErrNotListed = errors.New("agent not registered")

// NewClock returns a clock that stands still at a fixed date.
func NewClock() *clock.Fixed { return clock.NewFixed(time.Unix(1798761600, 0)) }

// DID parses s.
func DID(t testing.TB, s string) did.DID {
	t.Helper()
	d, err := did.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Key returns the Ed25519 key with the seed of 32 bytes n.
func Key(t testing.TB, n byte) crypto.Signer { return newKey(t, crypto.NewEd25519Signer, n) }

// Secp256k1Key returns the secp256k1 key with the scalar of 32 bytes n.
func Secp256k1Key(t testing.TB, n byte) crypto.Signer {
	return newKey(t, crypto.NewSecp256k1Signer, n)
}

func newKey(t testing.TB, newSigner func(secret.Bytes) (crypto.Signer, error), n byte) crypto.Signer {
	t.Helper()
	s, err := newSigner(secret.From(bytes.Repeat([]byte{n}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Registry is a did.KeyResolver over records in memory. It counts the reads.
type Registry struct {
	clock clock.Clock

	mu      sync.Mutex
	records map[string]did.Record
	err     error
	reads   int
}

// NewRegistry returns an empty registry that dates its answers by c.
func NewRegistry(c clock.Clock) *Registry {
	return &Registry{clock: c, records: map[string]did.Record{}}
}

// Resolve implements did.KeyResolver.
func (r *Registry) Resolve(_ context.Context, d did.DID) (did.Record, did.Observation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads++
	if r.err != nil {
		return did.Record{}, did.Observation{}, r.err
	}
	rec, ok := r.records[d.String()]
	if !ok {
		return did.Record{}, did.Observation{}, ErrNotListed
	}
	now, err := r.clock.Now()
	return rec, did.Observation{At: now, Source: "test"}, err
}

// Add lists d as an active agent with keys, each with its proof of possession.
func (r *Registry) Add(t testing.TB, d string, keys ...crypto.Signer) {
	t.Helper()
	rec := did.Record{DID: DID(t, d), IsActive: true}
	for _, k := range keys {
		data := k.Public().Bytes()
		proof, err := crypto.SignPoP(context.Background(), k, d, data)
		if err != nil {
			t.Fatal(err)
		}
		kind := did.KeyTypeEd25519
		if k.Public().Alg() == crypto.AlgES256K {
			kind = did.KeyTypeECDSA
		}
		rec.Keys = append(rec.Keys, did.Key{Type: kind, KeyData: data, Signature: proof.Bytes(), Verified: true})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records[d] = rec
}

// Edit changes the record of d.
func (r *Registry) Edit(d string, change func(*did.Record)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.records[d]
	change(&rec)
	r.records[d] = rec
}

// Fail makes every read fail with err, or work again for nil.
func (r *Registry) Fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

// Reads returns how often the registry was asked since the last call.
func (r *Registry) Reads() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.reads
	r.reads = 0
	return n
}

// Events is an obs.Tracer that keeps what it gets.
type Events struct {
	mu  sync.Mutex
	all []obs.Event
}

// Trace implements obs.Tracer.
func (e *Events) Trace(_ context.Context, ev obs.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.all = append(e.all, ev)
}

// Take returns the events since the last call.
func (e *Events) Take() []obs.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.all
	e.all = nil
	return out
}

// Rejections returns the reasons of the refused messages since the last call.
func (e *Events) Rejections() []obs.Reason {
	var out []obs.Reason
	for _, ev := range e.Take() {
		if ev.Outcome == obs.OutcomeRejected {
			out = append(out, ev.Reason)
		}
	}
	return out
}

// Settings returns the default settings with the tracer.
func Settings(t testing.TB, tracer obs.Tracer) core.Settings {
	t.Helper()
	s, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Agent returns the agent self, whose store of nonces is an hour old.
func Agent(t testing.TB, self string, key crypto.Signer, r did.KeyResolver, c *clock.Fixed, s core.Settings) httpwire.Config {
	t.Helper()
	c.Advance(-time.Hour)
	store, err := replay.NewMemStore(c, replay.Capacity{PerOwner: 100, PerScope: 100, Total: 100})
	c.Advance(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return httpwire.Config{Clock: c, Settings: s, Store: store, Resolver: r, Self: DID(t, self), Signer: key}
}
