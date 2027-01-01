# sage-gateway

Puts SAGE signatures (HTTP Message Signatures, RFC 9421, profiled by
[sage-spec](https://github.com/SAGE-X-project/sage-spec)) in front of and
behind HTTP services such as MCP servers, so agents that cannot sign or
verify themselves still get authenticated, tamper-evident, replay-protected
calls. It imports the Go core [`sage`](https://github.com/SAGE-X-project/sage)
as a library and adds nothing to the protocol.

| Mode | Command | What it does |
|---|---|---|
| Inbound (protect a server) | `sage-gateway serve` | Verifies every request's signature with the key that the on-chain registry has for the sender, forwards it to the upstream with `X-SAGE-Verified-DID`, and signs the response bound to the request |
| Outbound (sign for a client) | `sage-gateway client` | Accepts unsigned requests from a local client, signs them with the agent's key, forwards them, and returns only responses that the peer signed |

```
MCP client ──(plain HTTP, localhost)──▶ sage-gateway client ──(TLS, signed)──▶ sage-gateway serve ──(plain, verified DID)──▶ MCP server
```

It implements SAGE 0.9.0-draft.1.1. None of the checks can be turned off.

## Install

```bash
go install github.com/sage-x-project/sage-gateway/cmd/sage-gateway@latest
```

Both modes need three things:

1. **An agent in the registry.** `sage-did` of the Go core registers one. The
   gateway does not start when the registry does not list its key.
2. **The agent's signing key in the key store of `sage-crypto`**, which is
   encrypted. `sage-crypto generate DID` makes a key, usually in `~/.sage/keys`.
   `-passphrase-file` names a file whose first line is the passphrase; only
   your user may read it (`chmod 600`).
3. **A network file**, the same that `sage-did` reads. There is no default for
   the chain or for the address of the registry:

   ```json
   {
     "chainId": 11155111,
     "registry": "0x...",
     "endpoints": ["https://node-a.example/key", "https://node-b.example/key"]
   }
   ```

   All nodes must agree, and a single one needs `"singleTrustedNode": true`.
   Keep the file to yourself if the URLs hold access keys.

### Convert a key file

Plain JWK and PEM files are not read any more. Put the key into the store once,
then delete the file:

```bash
sage-crypto import did:sage:ethereum:0x2222… --in agent-b.jwk --format jwk
# a PEM file: --format pem; a secp256k1 key: --type secp256k1
```

## Protect an MCP server

```bash
sage-gateway serve \
  -listen 0.0.0.0:8443 -tls-cert cert.pem -tls-key key.pem \
  -origin https://mcp.example.com:8443 \
  -upstream http://127.0.0.1:3000 \
  -network ~/.sage/network.json \
  -did did:sage:ethereum:0x2222… \
  -storage-dir ~/.sage/keys -passphrase-file ~/.sage/passphrase
```

`-origin` is the scheme and authority that clients use. Their signatures cover
it, so a request that was signed for another address is refused. Without
`-tls-cert` only programs on the same computer can connect.

What `serve` checks on every request:

1. There is one `Signature-Input` and one `Signature` header with one and the
   same label. Two labels or two header lines are refused.
2. `keyid` is a `did:sage` DID, and `X-SAGE-DID` equals it.
3. The registry has the agent, it is active, and its key has a valid proof of
   possession. A result is used for `-cache-ttl` (1 minute, at most 5). If the
   registry cannot be read after that, the request is refused.
4. The signature covers the method, the URL and the body, with a fresh nonce.
   It is at most `-max-age` old (at most 5 minutes) and not from the future.

Every refusal is the same `401 authentication failed`. The reason is in the log
only. What the log says about the sender before it is verified is marked
`unverified=true`.

The upstream gets the headers that the signature covers, those of
`-unsigned-headers` (by default the ones that MCP needs: `Accept`,
`Mcp-Protocol-Version` and `Mcp-Session-Id`), and `X-SAGE-Verified-DID`, on
which it may authorise. All other headers are removed. Do not trust the value of
a header in `-unsigned-headers`: anyone on the way can change it. Nothing but the
gateway may be able to reach the upstream.

### Who gets in

Every active agent of the registry is authenticated, which does not mean that it
is allowed to do anything. Authorise on `X-SAGE-Verified-DID`, or name the agents
that you accept:

```bash
export SAGE_TRUSTED_AGENTS="did:sage:ethereum:0x1111…=<hex public key>;did=hexkey"
```

Or use `-trusted`. Then any other agent is refused before the registry is read,
and a listed one is refused when the registry has another key for it. The table
narrows the registry and does not replace it. `sage-crypto show DID` prints the
public key.

### Limits

- **The first minute.** A gateway that has just started does not know which
  nonces were used before, so it refuses what was signed until one minute after
  its start. The log has the time (`ready_at`). Several instances behind one
  address do not share their nonces, so run one.
- **No streams.** A signature covers the digest of the whole body, so a request
  and a response are held in memory, up to 16 MiB each. An event stream in
  answer to `GET` is refused with 405, as MCP provides for a server without one.
  An event stream that ends, in answer to `POST`, works.
- **10,000 requests of one agent and 100,000 of all agents** within about 6
  minutes. More are refused until older nonces expire.
- **No rate limit.** Each unknown DID costs a read of the registry. Limit the
  rate in front of the gateway, or use `-trusted`.

What it does not do (yet): capability or scope checks, session (HPKE)
establishment, stdio MCP bridging. See "Roadmap".

## Sign for a client

```bash
sage-gateway client \
  -listen 127.0.0.1:8080 \
  -upstream https://mcp.example.com:8443 \
  -peer-did did:sage:ethereum:0x2222… \
  -network ~/.sage/network.json \
  -did did:sage:ethereum:0x1111… \
  -storage-dir ~/.sage/keys -passphrase-file ~/.sage/passphrase
```

Point the MCP client at `http://127.0.0.1:8080/`. Every request is signed
over `@method @target-uri @authority content-type content-digest x-sage-did
date` with a fresh nonce. The response must be signed by `-peer-did` and bound
to the request (`@status`, `content-digest`, and the request's method, target,
authority, digest and signature via `;req`).

A response that is unsigned, changed, truncated or signed by someone else is a
failure: the client gets `502` without a body, and the reason is in the log. That
includes a 401 of the server, which nobody signs, so look at the log of the
server then.

Whoever can connect to `-listen` can act as the agent. It must be a loopback
address, and all programs on this computer can reach it.

Recipes for specific clients: [`docs/recipes/`](docs/recipes/).

## Library use

```go
import (
    "github.com/sage-x-project/sage/core/httpwire"

    "github.com/sage-x-project/sage-gateway/pkg/gateway/resolve"
    "github.com/sage-x-project/sage-gateway/pkg/gateway/verify"
)

network, err := resolve.LoadNetwork("network.json")
// settings: core.NewSettings, signer: keyfile.Load, store: replay.NewMemStore
resolver, err := resolve.NewDID(network, settings)
agent := httpwire.Config{Clock: network.Clock, Settings: settings, Store: store, Resolver: resolver, Self: myDID, Signer: signer}

handler, err := verify.Middleware(mcpHandler, verify.Options{Agent: agent, Origin: "https://mcp.example.com"})
```

`sign.ForwardProxy` is the handler of the mode `client`. To sign the requests of
a Go program, use `httpwire.NewTransport` of the Go core with the same
`httpwire.Config`.

`resolve.NewDID` reads the registry through a cache, `resolve.NewCached` puts
the cache in front of any resolver, and `(*resolve.Static).Restrict` narrows a
resolver to the agents of a table.

## Conformance

The signing and verification paths are the Go core's; this repository adds key
resolution, configuration and proxying. The Go core is checked against the
sage-spec vectors in its CI; the tests here send requests through both gateways
and cover changed, repeated and malformed headers, replay, timing, unknown,
inactive and revoked keys, an outage of the registry, and responses that are
unsigned, changed or truncated.

## Roadmap

- stdio MCP bridge (`sage-gateway mcp -- <server command>`) exposing a
  signed HTTP endpoint.
- Capability and scope authorisation from the agent card.
- HPKE session mode for payload encryption between two gateways.

## Licence

LGPL-3.0 (see `LICENSE`), the licence of the Go core it links.
