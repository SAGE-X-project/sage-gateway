package resolve

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/obs"

	"github.com/sage-x-project/sage-gateway/internal/gatewaytest"
)

const testRegistry = "0x0123456789012345678901234567890123456789"

var ctx = context.Background()

func policy(t *testing.T, c clock.Clock, tracer obs.Tracer) did.Policy {
	t.Helper()
	return did.Policy{Clock: c, Settings: gatewaytest.Settings(t, tracer)}
}

func TestParseStatic(t *testing.T) {
	ed := hex.EncodeToString(gatewaytest.Key(t, 1).Public().Bytes())
	k1 := hex.EncodeToString(gatewaytest.Secp256k1Key(t, 1).Public().Bytes())
	s, err := ParseStatic(gatewaytest.Alice + "=" + ed + "; did:sage:eth:0xb = 0x" + k1 + ";")
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 2 {
		t.Fatalf("len %d", s.Len())
	}
	// The table compares DIDs in their canonical form.
	if _, ok := s.key(gatewaytest.DID(t, "did:sage:ethereum:0xb")); !ok {
		t.Error("the other spelling of a DID is not found")
	}
	for _, bad := range []string{
		"nodid", "did:x=" + ed, gatewaytest.Alice, gatewaytest.Alice + "=zz", gatewaytest.Alice + "=00",
		gatewaytest.Alice + "=" + strings.Repeat("00", 32), // not a key
		gatewaytest.Alice + "#key-1=" + ed,
		"did:sage:ethereum:0xb=" + ed + ";did:sage:eth:0xb=" + k1, // one agent twice
	} {
		if _, err := ParseStatic(bad); err == nil || strings.Contains(err.Error(), core.AuthenticationFailedText) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// The table of trusted agents narrows what the registry says and replaces
// nothing of it (06 §2, §3.1).
func TestStaticRestricts(t *testing.T) {
	c := gatewaytest.NewClock()
	reg := gatewaytest.NewRegistry(c)
	alice, other := gatewaytest.Key(t, 1), gatewaytest.Key(t, 9)
	reg.Add(t, gatewaytest.Alice, alice)
	reg.Add(t, gatewaytest.Bob, gatewaytest.Key(t, 2))
	table := NewStatic()
	table.Add(gatewaytest.DID(t, gatewaytest.Alice), alice.Public())
	table.Add(gatewaytest.DID(t, gatewaytest.Carol), gatewaytest.Key(t, 3).Public())
	r := table.Restrict(reg, policy(t, c, nil))
	resolve := func(d string) error {
		_, _, err := r.Resolve(ctx, gatewaytest.DID(t, d))
		return err
	}

	if err := resolve(gatewaytest.Alice); err != nil {
		t.Errorf("listed in both: %v", err)
	}
	reg.Reads()
	if err := resolve(gatewaytest.Bob); !errors.Is(err, ErrUnknownDID) || reg.Reads() != 0 {
		t.Errorf("not in the table: %v", err)
	}
	if err := resolve(gatewaytest.Carol); !errors.Is(err, gatewaytest.ErrNotListed) {
		t.Errorf("not in the registry: %v", err)
	}
	reg.Add(t, gatewaytest.Alice, other)
	if err := resolve(gatewaytest.Alice); !errors.Is(err, ErrKey) {
		t.Errorf("another key in the registry: %v", err)
	}
	// 06 §3.1 selects the secp256k1 key, so that one counts, not any listed key.
	reg.Add(t, gatewaytest.Alice, alice, gatewaytest.Secp256k1Key(t, 1))
	if err := resolve(gatewaytest.Alice); !errors.Is(err, ErrKey) {
		t.Errorf("a key that is listed but not selected: %v", err)
	}
	reg.Add(t, gatewaytest.Alice, alice)
	reg.Edit(gatewaytest.Alice, func(rec *did.Record) { rec.IsActive = false })
	if err := resolve(gatewaytest.Alice); err == nil {
		t.Error("an inactive agent is accepted")
	}
}

func TestCheckKey(t *testing.T) {
	c := gatewaytest.NewClock()
	reg := gatewaytest.NewRegistry(c)
	key := gatewaytest.Key(t, 1)
	reg.Add(t, gatewaytest.Alice, key)
	p := policy(t, c, nil)
	d := gatewaytest.DID(t, gatewaytest.Alice)
	if err := CheckKey(ctx, reg, p, d, key.Public()); err != nil {
		t.Error(err)
	}
	if err := CheckKey(ctx, reg, p, d, gatewaytest.Key(t, 2).Public()); !errors.Is(err, ErrKey) {
		t.Errorf("another key: %v", err)
	}
	if err := CheckKey(ctx, reg, p, gatewaytest.DID(t, gatewaytest.Bob), key.Public()); !errors.Is(err, gatewaytest.ErrNotListed) {
		t.Errorf("not registered: %v", err)
	}
	reg.Edit(gatewaytest.Alice, func(rec *did.Record) { rec.IsActive = false })
	if err := CheckKey(ctx, reg, p, d, key.Public()); err == nil || strings.Contains(err.Error(), core.AuthenticationFailedText) {
		t.Errorf("the error does not say that the agent is not active: %v", err)
	}
}

// A result is served for at most the resolution age, and nothing older takes
// its place when the registry cannot be read (06 §3, E06-12).
func TestCachedTTL(t *testing.T) {
	c := gatewaytest.NewClock()
	reg := gatewaytest.NewRegistry(c)
	reg.Add(t, gatewaytest.Alice, gatewaytest.Key(t, 1))
	d := gatewaytest.DID(t, gatewaytest.Alice)
	r, err := NewCached(reg, c, gatewaytest.Settings(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, _, err := r.Resolve(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if n := reg.Reads(); n != 1 {
		t.Fatalf("%d reads, want 1", n)
	}
	reg.Fail(errors.New("node down"))
	c.Advance(time.Minute)
	if _, _, err := r.Resolve(ctx, d); err != nil || reg.Reads() != 0 {
		t.Fatalf("within the resolution age: %v", err)
	}
	c.Advance(time.Second)
	for range 2 {
		if _, _, err := r.Resolve(ctx, d); err == nil || reg.Reads() != 1 {
			t.Fatalf("after the resolution age: %v", err)
		}
	}
	reg.Fail(nil)
	if _, _, err := r.Resolve(ctx, d); err != nil {
		t.Fatalf("the failure is kept: %v", err)
	}
	if _, err := NewCached(reg, c, core.Settings{}); err == nil {
		t.Error("settings without limits are accepted")
	}
}

func TestTraced(t *testing.T) {
	c := gatewaytest.NewClock()
	reg := gatewaytest.NewRegistry(c)
	reg.Add(t, gatewaytest.Alice, gatewaytest.Key(t, 1))
	events := &gatewaytest.Events{}
	r := Traced(reg, gatewaytest.Settings(t, events))
	if _, _, err := r.Resolve(ctx, gatewaytest.DID(t, gatewaytest.Alice)); err != nil || len(events.Take()) != 0 {
		t.Fatal(err)
	}
	if _, _, err := r.Resolve(ctx, gatewaytest.DID(t, gatewaytest.Bob)); !errors.Is(err, gatewaytest.ErrNotListed) {
		t.Fatal(err)
	}
	ev := events.Take()
	if len(ev) != 1 || ev[0].Outcome != obs.OutcomeDiagnostic || ev[0].Detail.String() != gatewaytest.ErrNotListed.Error() ||
		ev[0].Subject.String() != gatewaytest.Bob || !ev[0].Subject.Unverified() {
		t.Errorf("%+v", ev)
	}
}

func writeNetwork(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadNetwork(t *testing.T) {
	c, err := LoadNetwork(writeNetwork(t, `{"chainId": 31337, "registry": "`+testRegistry+`", "endpoints": ["http://127.0.0.1:8545"],
		"singleTrustedNode": true, "confirmations": 1, "maxBlockAge": "5m"}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.ChainID != 31337 || c.Registry != testRegistry || len(c.Endpoints) != 1 || !c.SingleTrustedNode || c.Confirmations != 1 || c.MaxBlockAge != 5*time.Minute || c.Clock == nil {
		t.Errorf("%+v", c)
	}
	const secretURL = "https://node.example/access-key" //nolint:gosec // not a credential
	for name, content := range map[string]string{
		"empty":            ``,
		"unknown member":   `{"chainID": 1, "` + secretURL + `": 1}`,
		"two values":       `{} {}`,
		"not a duration":   `{"maxBlockAge": "long"}`,
		"endpoint as text": `{"endpoints": "` + secretURL + `"}`,
	} {
		if _, err := LoadNetwork(writeNetwork(t, content)); err == nil || strings.Contains(err.Error(), "access-key") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadNetwork("sepolia"); err == nil {
		t.Error("a name of a network is accepted")
	}
}

// Nothing about the registry has a default: what the file leaves out is an
// error (06 §2).
func TestNewDIDNeedsEverything(t *testing.T) {
	s := gatewaytest.Settings(t, nil)
	const nodes = `"endpoints": ["https://a.example", "https://b.example"]`
	good := `{"chainId": 1, "registry": "` + testRegistry + `", ` + nodes + `}`
	load := func(content string) ethereum.Config {
		c, err := LoadNetwork(writeNetwork(t, content))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if _, err := NewDID(load(good), s); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"no chain":                 `{"registry": "` + testRegistry + `", ` + nodes + `}`,
		"no registry":              `{"chainId": 11155111, ` + nodes + `}`,
		"no node":                  `{"chainId": 1, "registry": "` + testRegistry + `"}`,
		"one node":                 `{"chainId": 1, "registry": "` + testRegistry + `", "endpoints": ["https://a.example"]}`,
		"a node without TLS":       `{"chainId": 1, "registry": "` + testRegistry + `", "endpoints": ["http://a.example", "https://b.example"]}`,
		"the superseded registry":  `{"chainId": 11155111, "registry": "0xc7ecf7ad6ee71cb0d94f0eb00f46f1ddf432a808", ` + nodes + `}`,
		"blocks of any age at all": `{"chainId": 1, "registry": "` + testRegistry + `", "maxBlockAge": "0s", ` + nodes + `}`,
	} {
		if _, err := NewDID(load(content), s); !errors.Is(err, ethereum.ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
