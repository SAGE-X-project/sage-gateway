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
   The URLs often hold access keys, so only your user may read this file too
   (`chmod 600`).

### Convert a key file

Plain JWK and PEM files are not read any more. Put the key into the store once,
then delete the file:

```bash
sage-crypto import did:sage:ethereum:0x2222… --in agent-b.jwk --format jwk
# a PEM file: --format pem; a secp256k1 key: --type secp256k1
```

- **Ed25519**: a JWK, or a PEM file in PKCS #8 without a password.
- **secp256k1**: a JWK, or a PEM file that `sage-crypto` wrote (it has the line
  `Curve: secp256k1`). A PEM file of OpenSSL is refused.
- **P-256 and RSA** keys cannot be converted, because the registry of SAGE 0.9.0
  has no place for them. Make a new key with `sage-crypto generate` and register it.
- **An old secp256k1 file** can be refused with "a number in it is shorter than
  32 bytes". SAGE up to version 1.5.2 left out zero bytes at the start of `d`,
  `x` or `y`. The key is not lost: put the zero bytes back in front, so that
  there are 32, and encode the number in base64url again.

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
`-tls-cert` only programs on the same computer can connect. Only your user may
read the file of `-tls-key` (`chmod 600`). Both files are read once: restart the
gateway after you have renewed the certificate.

`-upstream` takes `http` and `https`. Plain `http` to another computer works, but
the log has a warning, because everybody on the way can read and change what is
sent. The gateway connects to the upstream itself and ignores `HTTP_PROXY`.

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
a header in `-unsigned-headers`: anyone on the way can change it. A header that
the signature covers is still only the agent's own claim, so the upstream must not
take `Remote-User`, `X-Real-Ip`, `X_Forwarded_For` and the like as if a proxy had
set them; only `X-SAGE-Verified-DID` is verified. Nothing but the gateway may be
able to reach the upstream.

Some things do not reach the upstream as they were sent:

- **Headers about the connection** (`Connection`, `Upgrade`, `TE` and the like)
  are removed, also when the signature covers them. A request to upgrade to
  another protocol arrives as a plain request.
- **`Origin`** is removed unless it is in `-unsigned-headers`. An MCP server that
  checks it sees a request without one and has to accept that. A web page does
  not have the key of an agent, so `serve` refuses what a page sends. Leave the
  check of the MCP server on all the same: a browser on that computer can go
  around the gateway.
- **A path with a `..` segment** is answered with 400, so no request leaves the
  path of `-upstream`.
- **`Content-Encoding`** has to be covered by the signature, or the request gets
  401. `client` and the Go core do not cover it, so they cannot send compressed
  bodies. A compressed answer of the upstream becomes a 502, except for gzip that
  `serve` has asked for and unpacks itself.

### Who gets in

Every active agent of the registry is authenticated, which does not mean that it
is allowed to do anything. Authorise on `X-SAGE-Verified-DID`, or name the agents
that you accept:

```bash
export SAGE_TRUSTED_AGENTS="did:sage:ethereum:0x1111…=<hex public key>;did=hexkey"
```

Or use `-trusted`. Then a request that names another agent is refused before its
body and the registry are read, and a listed agent is refused when the registry
has another key for it. The table narrows the registry and does not replace it.
`sage-crypto show DID` prints the public key.

### Limits

- **The first minute.** A gateway that has just started does not know which
  nonces were used before, so it refuses what was signed until one minute after
  its start. The log has the time (`ready_at`). Several instances behind one
  address do not share their nonces, so run one.
- **No streams.** A signature covers the digest of the whole body, so a request
  and a response are held in memory, up to `-max-body` each (16 MiB, which is
  also the most). An event stream in answer to `GET` is refused with 405, as MCP
  provides for a server without one. An event stream that ends, in answer to
  `POST`, works.
- **Time.** A request has to arrive within 60 seconds, otherwise it gets the 401.
  The upstream has 100 seconds for its whole answer, counted from when the request
  came. Then the sender gets a 504. An answer that breaks off or is over
  `-max-body` is a 502. Both are signed.
- **Connections.** `-max-connections` (256) are served at the same time; others
  wait until one ends. There is no HTTP/2, so each connection is one request at a
  time.
- **Memory.** A body has to be read before its signature can be checked, so
  strangers can make the gateway hold some. All request bodies together have
  room for 8 of `-max-body`, and so have all answers of the upstream. The first
  64 KiB of each body are not counted, so small messages still pass when large
  ones use up the room. A large one waits for 1 to 3 seconds whenever there is
  no room. Then a request gets the same 401 as every other refusal, and the log
  says `no room for the body now`; the sender can send it again. When more than
  8 requests of 16 MiB come together, expect some to be refused. For an answer
  of the upstream without room, the sender gets a signed `503` with
  `Retry-After`. An agent of the registry that does not read its large answers
  can cause that 503 for the large answers of others, for up to 120 seconds.
  While a body is read, it takes about twice its size, so plan for about 800 MiB
  with the default, or choose a smaller `-max-body` if your tools allow it.
- **10,000 requests of one agent and 100,000 of all agents** within about 6
  minutes. More are refused until older nonces expire.
- **No rate limit.** One sender can take all connections and the room for bodies,
  and each unknown DID costs a read of the registry. A public listener needs a
  limit for each address in front of the gateway. `-trusted` does not replace that
  limit. It stops reads of the registry for other DIDs, and bodies under a name
  that is not listed. But it compares only the DID in `keyid`, which nobody has
  verified yet: whoever writes a listed DID there can send a body, and is refused
  only after that. The time until the answer shows whether a DID is listed.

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

The local client gets only those headers of a response that the signature
covers, such as `Content-Type`, and those of `-unsigned-headers`. Others are
dropped, such as `Location` and `Set-Cookie`, so a redirect arrives without its
target. A request with a `Content-Encoding` gets 415, because its signature
would not cover that.

Whoever can connect to `-listen` can act as the agent. It must be a loopback
address, and all programs on this computer can reach it. Web pages in a browser
on this computer could reach it as well, so `client` answers 403 to a request if

- its `Host` is not `localhost` or a loopback address with the port of `-listen`,
- it has an `Origin` that is not `http://` and such an address, or
- it has a `Sec-Fetch-Site` other than `same-origin` or `none`.

`curl` and the HTTP clients of Node.js, Bun and Python send neither of the last
two. A name of your own for this computer, in the hosts file or in a container
network, does not work in the URL: use `localhost` or `127.0.0.1`. An old browser
without `Sec-Fetch-Site` can still cause a signed `GET` without an `Origin`, for
example for an image; the page cannot read the answer.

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

The handlers limit the bodies that they hold. The number of connections and the
timeouts are up to your `http.Server`; with HTTP/2 also the number of streams.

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
