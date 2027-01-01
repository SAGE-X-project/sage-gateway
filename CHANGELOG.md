# Changelog

## Unreleased

- First skeleton: `sage-gateway serve` (verifying reverse proxy with
  response signing) and `sage-gateway client` (signing forward proxy with
  response verification); library packages `keyfile`, `resolve`, `verify` and
  `sign`; recipes for Claude Code, Codex and Hermes.
- **The gateway follows SAGE 0.9.0-draft.1.1.** It uses the modules `core`,
  `adapters/registry/ethereum` and `adapters/keystore/file` of `sage` instead of
  its root module. There is no tag of them yet; the version is that of commit
  `3a65bad378c6`. Both gateways of a connection have to be changed together, and
  the agents have to be in the new registry.

  What is stricter:
  - A request with two signature labels, a repeated signature header, a malformed
    one or a component that is covered twice is answered with 401.
  - Responses are always signed. In the mode `client` a response that the peer
    did not sign for the request is a failure: 502 without a body.
  - Keys come from the one configured registry only, and need a proof of
    possession there. A result is used for at most 5 minutes. When the registry
    cannot be read after that, requests are refused.
  - Nodes must agree on the registry's answer. The gateway knows no address of a
    registry and no chain by itself.
  - The gateway does not start when the registry does not list its key.
  - After a start, requests that were signed within its first minute are refused.
  - Only headers that the signature covers reach the other side, except for those
    of `-unsigned-headers`.
  - Plain HTTP is taken from the same computer only. `client` listens on a
    loopback address only.
  - The log has what an unverified sender says about itself only in fields marked
    `unverified`. That includes the lines of the HTTP server.
  - `client` takes requests only for `localhost` or a loopback address with its own
    port, and none of a web page: it checks `Host`, `Origin` and `Sec-Fetch-Site`
    and answers 403. It does not pass on informational answers (1xx).
  - The upstream never gets headers about the connection (`Connection`, `Upgrade`,
    `TE` and the like), nor a second spelling of `X-SAGE-DID` or
    `X-SAGE-Verified-DID`. It always gets `X-SAGE-Verified-DID`, whatever the
    headers of the caller say.
  - A path with a `..` segment is answered with 400.
  - `serve` takes a request with `Content-Encoding` only if the signature covers
    it. `client` does not send one (415), because its signature does not cover the
    header. An answer with one is a failure (502) in both modes.
  - The number of connections, the bytes of all bodies held at the same time and
    the time for the upstream are limited. A large request without room gets the
    same 401 as every other refusal. For a large answer of the upstream without
    room, the sender gets a signed 503 with `Retry-After`. There is no HTTP/2.
  - A request whose `keyid` is not a `did:sage` DID is refused before its body is
    read, and with `-trusted` also one that names another agent.
  - An answer of the upstream that is over the limit, breaks off or takes too long
    is a signed 502 or 504, with a line in the log.
  - `serve` connects to the upstream directly, whatever `HTTP_PROXY` says, and logs
    a warning for plain HTTP to another computer. The log has no query of the URL.

  Flags that changed:

  | Flag | Now |
  |---|---|
  | `-network` | required; a JSON file with the chain, the registry and the nodes, as for `sage-did`, instead of the name of a preset; only your user may read it |
  | `-did`, `-storage-dir` | required; `-storage-dir` is the encrypted key store of `sage-crypto` |
  | `-key-id` | the name of the key in the store, if the DID has several |
  | `-trusted`, `$SAGE_TRUSTED_AGENTS` | same format; narrows the registry to these agents and keys instead of taking its place |
  | `-cache-ttl` | default 1 minute instead of 5, at most 5 minutes |
  | `-max-age` (`serve`) | at most 5 minutes |
  | `-sign-responses` (`serve`) | default true; false is refused |
  | `-peer-did` (`client`) | required |
  | `-listen` | `serve`: another address than a loopback one needs `-tls-cert`; `client`: loopback only |
  | `-passphrase-file` | new, required |
  | `-origin` (`serve`) | new, required; replaces `-authority` and has the scheme too |
  | `-tls-cert`, `-tls-key` (`serve`) | new; only your user may read the key |
  | `-upstream` | `http` or `https` only |
  | `-max-body` | new; the maximum bytes of a body, default and at most 16777216 |
  | `-max-connections` | new; default 256 |
  | `-unsigned-headers` | new; default `Accept,Mcp-Protocol-Version,Mcp-Session-Id` |
  | `-key`, `-key-format` | gone; `sage-crypto import` puts a JWK or PEM file into the store |
  | `-keyid` | gone; it is always the DID |
  | `-rpc`, `-registry` | gone; they are in the file of `-network` |
  | `-negative-cache-ttl` | gone; a failed lookup is not cached |
  | `-authority` (`serve`) | gone; use `-origin` |

  A flag that is gone is an error that says what to do, as is an argument that is
  not a flag.

  `sage-crypto import` takes Ed25519 and secp256k1 keys. P-256 and RSA keys cannot
  be converted. It refuses an old secp256k1 file in which `d`, `x` or `y` is
  shorter than 32 bytes, because SAGE up to version 1.5.2 left out zero bytes at
  the start; the README says how to repair it.

  Library packages:
  - `resolve`: `KeyResolver`, `Cached`, `DIDOptions` and
    `Static.ResolvePublicKey` are gone, and a resolver is a `did.KeyResolver` of
    the core. `Static` no longer resolves; `Static.Restrict` narrows a resolver.
    `Static.Add` takes a `did.DID` and a `crypto.PublicKey` of the core.
    `NewCached` and `NewDID` have other parameters. `ParseDID`, `LoadNetwork`,
    `CheckKey`, `Traced`, `ErrKey` and `Static.Has` are new. `LoadNetwork` refuses a
    file that others can read.
  - `keyfile`: `Load` returns a `crypto.Signer` of the core. `Source` has
    `StorageDir`, `DID`, `KeyID` and `PassphraseFile`; `File` and `Format` are
    gone, as are the functions `Signer`, `Algorithm` and `KeyID`.
  - `verify`: `Options` has `Agent`, `Origin`, `Plaintext`, `UnsignedHeaders`,
    `Trusted` and `Timeout` instead of its old fields. `Middleware` and
    `ReverseProxy` also return an error. `DefaultTimeout` is new.
  - `sign`: `Transport` and `Components` are gone; use `httpwire.NewTransport` of
    the core. `ForwardProxy` takes `Options` and also returns an error.
- The toolchain is go1.26.12, and CI runs `govulncheck` for every change and once a
  week.
