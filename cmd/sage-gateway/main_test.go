package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/adapters/keystore/file"
	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/secret"

	"github.com/sage-x-project/sage-gateway/internal/gatewaytest"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/resolve"
)

const (
	alice = gatewaytest.Alice
	bob   = gatewaytest.Bob
)

var ctx = context.Background()

// setup has what the two modes need: a store with the keys of alice and bob, a
// file with its passphrase, and a registry in memory in place of that of the
// network file.
type setup struct {
	dir, passphrase string
	clock           *clock.Fixed
	registry        *gatewaytest.Registry
	source          source
}

func newSetup(t *testing.T) *setup {
	t.Helper()
	t.Setenv("SAGE_TRUSTED_AGENTS", "")
	s := &setup{dir: filepath.Join(t.TempDir(), "keys"), passphrase: filepath.Join(t.TempDir(), "passphrase"), clock: gatewaytest.NewClock()}
	if err := os.WriteFile(s.passphrase, []byte("correct horse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := file.Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	s.registry = gatewaytest.NewRegistry(s.clock)
	for d, seed := range map[string]byte{alice: 1, bob: 2} {
		id := file.ID{DID: gatewaytest.DID(t, d), Role: file.RoleSigning}
		if err := store.Import(id, file.KeyTypeEd25519, secret.From(bytes.Repeat([]byte{seed}, 32)), secret.From([]byte("correct horse")), file.WriteOptions{}); err != nil {
			t.Fatal(err)
		}
		s.registry.Add(t, d, gatewaytest.Key(t, seed))
	}
	s.source = source{
		network: func(string) (ethereum.Config, error) { return ethereum.Config{Clock: s.clock}, nil },
		registry: func(c ethereum.Config, settings core.Settings) (did.KeyResolver, error) {
			return resolve.NewCached(s.registry, c.Clock, settings)
		},
	}
	return s
}

func (s *setup) args(agent string, more ...string) []string {
	return append([]string{"-storage-dir", s.dir, "-passphrase-file", s.passphrase, "-network", "network.json", "-did", agent}, more...)
}

// start serves srv on l until the test ends.
func start(t *testing.T, srv *server, l *net.TCPListener) {
	t.Helper()
	go func() { _ = srv.serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
}

func listen(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Both modes, with the flags of the README.
func TestServeAndClient(t *testing.T) {
	log := captureLog(t)
	s := newSetup(t)
	received := make(chan http.Header, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header
		_, _ = io.WriteString(w, "done")
	}))
	defer upstream.Close()
	l := listen(t)
	origin := "http://" + l.Addr().String()
	trusted := alice + "=" + hex.EncodeToString(gatewaytest.Key(t, 1).Public().Bytes())
	server, err := newServe(ctx, s.args(bob, "-listen", l.Addr().String(), "-upstream", upstream.URL, "-origin", origin, "-trusted", trusted, "-sign-responses"), s.source)
	if err != nil {
		t.Fatal(err)
	}
	start(t, server, l)
	l = listen(t)
	local := "http://" + l.Addr().String()
	client, err := newClient(ctx, s.args(alice, "-upstream", origin, "-peer-did", bob), s.source)
	if err != nil {
		t.Fatal(err)
	}
	start(t, client, l)
	get := func() (int, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, local+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Accept", "text/plain")
		r.Header.Set("X-Other", "1")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}
	// A new gateway does not know which nonces were used before it started.
	if status, body := get(); status != http.StatusBadGateway || body != "" {
		t.Errorf("in the first minute: %d %q", status, body)
	}
	if !strings.Contains(log.String(), "reason=replay") || !strings.Contains(log.String(), "remote=127.0.0.1:") {
		t.Errorf("the log does not have the reason and the address: %s", log)
	}
	s.clock.Advance(time.Minute + time.Second)
	if status, body := get(); status != http.StatusOK || body != "done" {
		t.Fatalf("%d %q: %s", status, body, log)
	}
	if h := <-received; h.Get("X-SAGE-Verified-DID") != alice || h.Get("Accept") != "text/plain" || h.Get("X-Other") != "" {
		t.Errorf("the upstream got %v", h)
	}
	// The registry has another key now than the one that -trusted names.
	s.registry.Add(t, alice, gatewaytest.Key(t, 9))
	s.clock.Advance(time.Minute + time.Second)
	if status, _ := get(); status != http.StatusBadGateway {
		t.Errorf("another key: %d", status)
	}
	if !strings.Contains(log.String(), resolve.ErrKey.Error()) {
		t.Errorf("the log does not have the cause: %s", log)
	}
	if strings.Contains(log.String(), "correct horse") {
		t.Error("the log has the passphrase")
	}
}

// certificate writes a certificate for 127.0.0.1 and its key.
func certificate(t *testing.T) (cert, key string, roots *x509.CertPool) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := errors.Join(os.WriteFile(cert, certPEM, 0o600), os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600)); err != nil {
		t.Fatal(err)
	}
	roots = x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	return cert, key, roots
}

func TestServeTLS(t *testing.T) {
	log := captureLog(t)
	s := newSetup(t)
	cert, key, roots := certificate(t)
	server, err := newServe(ctx, s.args(bob, "-listen", "0.0.0.0:8443", "-upstream", "http://127.0.0.1:1", "-origin", "https://mcp.example.com", "-tls-cert", cert, "-tls-key", key), s.source)
	if err != nil {
		t.Fatal(err)
	}
	l := listen(t)
	start(t, server, l)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	resp, err := c.Get("https://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("an unsigned request: %d", resp.StatusCode)
	}
	// With a certificate nobody is served without TLS, not even from this
	// computer.
	plain := httptest.NewServer(server.Handler)
	defer plain.Close()
	if resp, err = http.Get(plain.URL); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(log.String(), "reason=plaintext") {
		t.Errorf("without TLS: %d, %s", resp.StatusCode, log)
	}
}

func TestRefusedFlags(t *testing.T) {
	s := newSetup(t)
	cert, _, _ := certificate(t)
	serveArgs := s.args(bob, "-upstream", "http://127.0.0.1:1", "-origin", "https://mcp.example.com")
	clientArgs := s.args(alice, "-upstream", "https://mcp.example.com", "-peer-did", bob)
	type start func(context.Context, []string, source) (*server, error)
	if _, err := newServe(ctx, serveArgs, s.source); err != nil {
		t.Fatal(err)
	}
	if _, err := newClient(ctx, clientArgs, s.source); err != nil {
		t.Fatal(err)
	}
	both := map[string]start{"serve": newServe, "client": newClient}
	only := func(mode string) map[string]start { return map[string]start{mode: both[mode]} }
	for _, c := range []struct {
		modes map[string]start
		add   string // flags that take the place of the good ones
		want  string // in the error
	}{
		{both, "-upstream=", "-upstream is required"},
		{both, "-upstream=mcp.example.com", "-upstream"},
		{both, "-upstream=https://user:hunter2@mcp.example.com", "-upstream"},
		{both, "-did=", "-did is required"},
		{both, "-did=did:web:example.com", "-did"},
		{both, "-network=", "-network is required"},
		{both, "-storage-dir=", "-storage-dir"},
		{both, "-passphrase-file=", "-passphrase-file"},
		{both, "-key-id=other", "sage-crypto import"},
		{both, "-cache-ttl=5m1s", "at most 5m"},
		{both, "-cache-ttl=0s", "at most 5m"},
		{both, "-max-body=16777217", "-max-body"},
		{both, "-max-body=0", "-max-body"},
		{both, "-max-connections=0", "-max-connections"},
		{both, "-upstream=ftp://127.0.0.1", "http or https"},
		{both, "-unsigned-headers=a b", "-unsigned-headers"},
		{both, "-trusted=" + alice, "-trusted"},
		{both, "-did=did:sage:ethereum:0x3", "signing key"},
		{both, "-listen=127.0.0.1", "-listen"},
		{both, "-key=agent.jwk", "sage-crypto import"},
		{both, "-key-format=pem", "sage-crypto import"},
		{both, "-keyid=" + bob + "#key-1", "-keyid is gone"},
		{both, "-rpc=https://node.example/hunter2", "-network"},
		{both, "-registry=0x0123456789012345678901234567890123456789", "-network"},
		{both, "-negative-cache-ttl=30s", "-negative-cache-ttl is gone"},
		{both, "surplus", "surplus"},
		{only("serve"), "-origin=", "-origin is required"},
		{only("serve"), "-origin=mcp.example.com", "-origin"},
		{only("serve"), "-origin=http://mcp.example.com", "-origin"},
		{only("serve"), "-authority=mcp.example.com", "-origin"},
		{only("serve"), "-sign-responses=false", "always signed"},
		{only("serve"), "-max-age=5m1s", "at most 5m"},
		{only("serve"), "-max-age=0s", "at most 5m"},
		{only("serve"), "-listen=0.0.0.0:8443", "-tls-cert"},
		{only("serve"), "-listen=:8443", "-tls-cert"},
		{only("serve"), "-tls-cert=" + cert, "-tls-key"},
		{only("client"), "-peer-did=", "-peer-did is required"},
		{only("client"), "-listen=0.0.0.0:8080", "-listen"},
		{only("client"), "-upstream=http://mcp.example.com", "https"},
	} {
		for mode, start := range c.modes {
			args := serveArgs
			if mode == "client" {
				args = clientArgs
			}
			_, err := start(ctx, append(args[:len(args):len(args)], c.add), s.source)
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s %s: %v", mode, c.add, err)
			}
		}
	}
}

// Without its key in the registry every peer would refuse the agent, and without
// a registry the gateway could verify nobody, so it does not start.
func TestStartNeedsTheRegistry(t *testing.T) {
	s := newSetup(t)
	args := s.args(bob, "-upstream", "http://127.0.0.1:1", "-origin", "https://mcp.example.com")
	s.registry.Add(t, bob, gatewaytest.Key(t, 9))
	if _, err := newServe(ctx, args, s.source); !errors.Is(err, resolve.ErrKey) {
		t.Errorf("another key: %v", err)
	}
	s.registry.Fail(errors.New("node down"))
	if _, err := newServe(ctx, args, s.source); err == nil || !strings.Contains(err.Error(), "node down") {
		t.Errorf("no registry: %v", err)
	}
	// What the gateway uses outside of tests reads the file and has no default.
	network := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(network, []byte(`{"chainId": 11155111, "endpoints": ["https://a.example", "https://b.example"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServe(ctx, append(args, "-network", network), configured); !errors.Is(err, ethereum.ErrConfig) || !strings.Contains(err.Error(), "registry") {
		t.Errorf("no registry address: %v", err)
	}
	if _, err := newServe(ctx, append(args, "-network", "sepolia"), configured); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "JSON file") {
		t.Errorf("the name of a network: %v", err)
	}
}

func TestTrustedAgentsFromTheEnvironment(t *testing.T) {
	s := newSetup(t)
	t.Setenv("SAGE_TRUSTED_AGENTS", "not an entry")
	if _, err := newServe(ctx, s.args(bob, "-upstream", "http://127.0.0.1:1", "-origin", "https://mcp.example.com"), s.source); err == nil || !strings.Contains(err.Error(), "-trusted") {
		t.Errorf("%v", err)
	}
}
