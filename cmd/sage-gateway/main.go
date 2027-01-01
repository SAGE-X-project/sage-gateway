// sage-gateway puts SAGE (RFC 9421) signatures in front of and behind HTTP
// services such as MCP servers.
//
//	sage-gateway serve  -listen 0.0.0.0:8443 -tls-cert cert.pem -tls-key key.pem -origin https://mcp.example.com:8443 \
//	    -upstream http://127.0.0.1:3000 -network network.json \
//	    -did did:sage:... -storage-dir ~/.sage/keys -passphrase-file passphrase [-trusted "did=hexkey;..."]
//	sage-gateway client -listen 127.0.0.1:8080 -upstream https://mcp.example.com:8443 -peer-did did:sage:... \
//	    -network network.json -did did:sage:... -storage-dir ~/.sage/keys -passphrase-file passphrase
//	sage-gateway version
//
// serve verifies inbound requests with the keys of the on-chain registry before
// it forwards them to the upstream, and signs the responses. client accepts
// unsigned requests from a local client, signs them, forwards them to the
// upstream and returns only responses that the peer signed.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"
	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/fetch"
	"github.com/sage-x-project/sage/core/httpwire"
	"github.com/sage-x-project/sage/core/replay"

	"github.com/sage-x-project/sage-gateway/internal/loopback"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/keyfile"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/resolve"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/sign"
	"github.com/sage-x-project/sage-gateway/pkg/gateway/verify"
)

// Version is set at build time.
var Version = "dev"

// mcpHeaders are the headers that MCP needs and that no signature of a SAGE client
// covers.
const mcpHeaders = "Accept,Mcp-Protocol-Version,Mcp-Session-Id"

// nonces bounds the memory for the nonces of accepted requests, which are kept
// for up to seven minutes. A sender that uses up its part, or everybody
// together, is refused until old ones expire.
var nonces = replay.Capacity{PerOwner: 10_000, PerScope: 100_000, Total: 100_000}

// source is where the keys of agents come from. A test has another one than
// configured.
type source struct {
	network  func(path string) (ethereum.Config, error)
	registry func(ethereum.Config, core.Settings) (did.KeyResolver, error)
}

var configured = source{network: resolve.LoadNetwork, registry: resolve.NewDID}

// common has the flags of both modes.
type common struct {
	listen, upstream                       string
	did, storageDir, keyID, passphraseFile string
	network, trusted, unsignedHeaders      string
	cacheTTL                               time.Duration
	maxBody                                int64
	maxConnections                         int
	gone                                   []error // flags that were given but are gone
}

func (c *common) flags(fs *flag.FlagSet) {
	fs.StringVar(&c.listen, "listen", "127.0.0.1:8080", "address to listen on")
	fs.StringVar(&c.upstream, "upstream", "", "upstream base URL (required)")
	fs.StringVar(&c.did, "did", "", "this agent's DID (required)")
	fs.StringVar(&c.storageDir, "storage-dir", "", "key store of sage-crypto, usually ~/.sage/keys (required)")
	fs.StringVar(&c.keyID, "key-id", "", "name of the signing key in -storage-dir, if the DID has several")
	fs.StringVar(&c.passphraseFile, "passphrase-file", "", "file whose first line is the passphrase of the key (required)")
	fs.StringVar(&c.network, "network", "", "JSON file with the chain, the registry address and the nodes, as for sage-did (required)")
	fs.StringVar(&c.trusted, "trusted", os.Getenv("SAGE_TRUSTED_AGENTS"), "accept only these agents of the registry, and only with these keys: did=hexkey;did=hexkey (default $SAGE_TRUSTED_AGENTS)")
	fs.StringVar(&c.unsignedHeaders, "unsigned-headers", mcpHeaders, "comma-separated headers to pass on from the other gateway although no signature covers them")
	fs.DurationVar(&c.cacheTTL, "cache-ttl", core.RecommendedResolutionAge, "how long a key from the registry is used, at most 5m")
	fs.Int64Var(&c.maxBody, "max-body", core.SpecMaxDigestBodyBytes, "maximum bytes of a request or response body, at most 16777216")
	fs.IntVar(&c.maxConnections, "max-connections", 256, "maximum connections at the same time; others wait")
	const convert = "convert the file with `sage-crypto import DID --in FILE --format jwk` (or pem), then use -storage-dir and -passphrase-file"
	c.removed(fs, "key", convert)
	c.removed(fs, "key-format", convert)
	c.removed(fs, "keyid", "the keyid is the DID")
	c.removed(fs, "rpc", "put the nodes into the file of -network")
	c.removed(fs, "registry", "put the address into the file of -network")
	c.removed(fs, "negative-cache-ttl", "a failed lookup is not cached")
}

// removed defines a flag that is gone, so that whoever still uses it learns what
// to do. The error does not quote the value, which can hold an access key.
func (c *common) removed(fs *flag.FlagSet, name, hint string) {
	fs.Func(name, "gone: "+hint, func(string) error {
		c.gone = append(c.gone, fmt.Errorf("-%s is gone: %s", name, hint))
		return nil
	})
}

// errUsage is returned after package flag has printed what is wrong.
var errUsage = errors.New("wrong flags")

func (c *common) parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if fs.NArg() > 0 { // package flag ignores every flag after it
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if c.maxConnections < 1 {
		return fmt.Errorf("-max-connections %d: at least 1", c.maxConnections)
	}
	return errors.Join(c.gone...)
}

// agent opens the key of this agent and connects it to the registry. The table
// of trusted agents is nil without -trusted.
func (c *common) agent(ctx context.Context, from source, maxAge time.Duration) (_ httpwire.Config, table *resolve.Static, _ error) {
	var none httpwire.Config
	for _, f := range []struct{ name, value string }{
		{"-did", c.did}, {"-storage-dir", c.storageDir}, {"-passphrase-file", c.passphraseFile}, {"-network", c.network},
	} {
		if f.value == "" {
			return none, nil, fmt.Errorf("%s is required", f.name)
		}
	}
	self, err := resolve.ParseDID(c.did)
	if err != nil {
		return none, nil, fmt.Errorf("-did: %w", err)
	}
	network, err := from.network(c.network)
	if err != nil {
		return none, nil, fmt.Errorf("-network takes a JSON file with chainId, registry and endpoints: %w", err)
	}
	limits := core.DefaultLimits()
	limits.MaxAge, limits.MaxResolutionAge, limits.MaxDigestBodyBytes = maxAge, c.cacheTTL, c.maxBody
	settings, err := core.NewSettings(core.WithSpecVersion(string(core.V0_9_0_Draft1_1)), core.WithLimits(limits), core.WithTracer(tracer{slog.Default()}))
	if err != nil {
		return none, nil, fmt.Errorf("-max-age and -cache-ttl must be over 0 and at most 5m, -max-body over 0 and at most 16777216: %w", err)
	}
	if c.trusted != "" {
		if table, err = resolve.ParseStatic(c.trusted); err != nil {
			return none, nil, fmt.Errorf("-trusted or $SAGE_TRUSTED_AGENTS: %w", err)
		}
	}
	signer, err := keyfile.Load(keyfile.Source{StorageDir: c.storageDir, DID: self, KeyID: c.keyID, PassphraseFile: c.passphraseFile})
	if err != nil {
		return none, nil, err
	}
	resolver, err := from.registry(network, settings)
	if err != nil {
		return none, nil, fmt.Errorf("-network: %w", err)
	}
	policy := did.Policy{Clock: network.Clock, Settings: settings}
	if err := resolve.CheckKey(ctx, resolver, policy, self, signer.Public()); err != nil {
		return none, nil, fmt.Errorf("check the key of %s in the registry: %w", self, err)
	}
	if table != nil {
		resolver = table.Restrict(resolver, policy)
	}
	store, err := replay.NewMemStore(network.Clock, nonces)
	if err != nil {
		return none, nil, err
	}
	return httpwire.Config{Clock: network.Clock, Settings: settings, Store: store, Resolver: resolve.Traced(resolver, settings), Self: self, Signer: signer}, table, nil
}

func (c *common) headers() []string {
	var out []string
	for name := range strings.SplitSeq(c.unsignedHeaders, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = run(newServe, os.Args[2:])
	case "client":
		err = run(newClient, os.Args[2:])
	case "version":
		fmt.Println("sage-gateway", Version)
	default:
		usage()
		os.Exit(2)
	}
	switch {
	case errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errUsage):
		os.Exit(2)
	case err != nil:
		fmt.Fprintln(os.Stderr, "sage-gateway:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sage-gateway <serve|client|version> [flags]")
}

// newServe returns the server of the mode serve.
func newServe(ctx context.Context, args []string, from source) (*server, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var c common
	c.flags(fs)
	origin := fs.String("origin", "", "scheme and authority under which clients reach this gateway, such as https://mcp.example.com:8443 (required)")
	cert := fs.String("tls-cert", "", "certificate file (PEM); without it only connections from this computer are taken")
	key := fs.String("tls-key", "", "key file (PEM) of -tls-cert")
	signResponses := fs.Bool("sign-responses", true, "responses are always signed; false is refused")
	maxAge := fs.Duration("max-age", core.SpecMaxAge, "maximum signature age, at most 5m")
	c.removed(fs, "authority", "use -origin, which has the scheme too")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	upstream, err := parseUpstream(c.upstream)
	if err != nil {
		return nil, err
	}
	if !*signResponses {
		return nil, errors.New("-sign-responses=false: responses are always signed, because a client refuses one without a signature")
	}
	if *origin == "" {
		return nil, errors.New("-origin is required")
	}
	options := verify.Options{Origin: *origin, Plaintext: httpwire.PlaintextLoopback, UnsignedHeaders: c.headers()}
	var tlsConfig *tls.Config
	if *cert != "" || *key != "" {
		if tlsConfig, err = loadTLS(*cert, *key); err != nil {
			return nil, err
		}
		options.Plaintext = httpwire.PlaintextRefused
	} else if !localListener(c.listen) {
		return nil, fmt.Errorf("-listen %q is not a loopback address with a port: set -tls-cert and -tls-key", c.listen)
	}
	var table *resolve.Static
	if options.Agent, table, err = c.agent(ctx, from, *maxAge); err != nil {
		return nil, err
	}
	if table != nil {
		options.Trusted = table.Has
	}
	h, err := verify.ReverseProxy(upstream, options)
	if err != nil {
		return nil, fmt.Errorf("-origin %q (https, or http to a loopback address, without a path) or -unsigned-headers %q: %w", *origin, c.unsignedHeaders, err)
	}
	if upstream.Scheme == "http" && !loopback.Host(upstream.Hostname()) {
		slog.Warn("requests and responses go to the upstream without TLS: everybody on the way can read and change them", "upstream", withoutQuery(upstream))
	}
	agent := options.Agent
	slog.Info("sage-gateway serve", "listen", c.listen, "origin", *origin, "upstream", withoutQuery(upstream), "did", agent.Self.String(),
		"key", crypto.KeyIDOf(agent.Signer.Public()).String(), "only_trusted", table != nil,
		"ready_at", agent.Store.RestoredAt().Add(agent.Settings.Limits().MaxClockSkew))
	srv := newServer(c.listen, h, agent.Settings)
	srv.TLSConfig = tlsConfig
	return &server{Server: srv, maxConnections: c.maxConnections}, nil
}

// newClient returns the server of the mode client.
func newClient(ctx context.Context, args []string, from source) (*server, error) {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	var c common
	c.flags(fs)
	peerDID := fs.String("peer-did", "", "agent that has to sign the responses (required)")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	upstream, err := parseUpstream(c.upstream)
	if err != nil {
		return nil, err
	}
	if !localListener(c.listen) {
		return nil, fmt.Errorf("-listen %q is not a loopback address with a port: whoever reaches the client can act as the agent", c.listen)
	}
	if *peerDID == "" {
		return nil, errors.New("-peer-did is required: a response that the peer did not sign is a failure")
	}
	peer, err := resolve.ParseDID(*peerDID)
	if err != nil {
		return nil, fmt.Errorf("-peer-did: %w", err)
	}
	agent, _, err := c.agent(ctx, from, core.SpecMaxAge)
	if err != nil {
		return nil, err
	}
	connections, err := fetch.NewOperator(connectionOptions(c.maxBody))
	if err != nil {
		return nil, err
	}
	h, err := sign.ForwardProxy(upstream, sign.Options{Agent: agent, Peer: peer, Connections: connections, UnsignedHeaders: c.headers()})
	if err != nil {
		return nil, fmt.Errorf("-upstream or -unsigned-headers %q: %w", c.unsignedHeaders, err)
	}
	slog.Info("sage-gateway client", "listen", c.listen, "upstream", withoutQuery(upstream), "did", agent.Self.String(),
		"key", crypto.KeyIDOf(agent.Signer.Public()).String(), "peer", peer.String())
	return &server{Server: newServer(c.listen, h, agent.Settings), maxConnections: c.maxConnections}, nil
}

func parseUpstream(s string) (*url.URL, error) {
	if s == "" {
		return nil, errors.New("-upstream is required")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("-upstream needs http or https and a host, and no user or password")
	}
	return u, nil
}

// withoutQuery returns u for the log. A query can hold an access key.
func withoutQuery(u *url.URL) string { return u.Scheme + "://" + u.Host + u.EscapedPath() }
