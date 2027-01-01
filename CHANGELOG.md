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
    `unverified`.

  Flags that changed:

  | Flag | Now |
  |---|---|
  | `-network` | required; a JSON file with the chain, the registry and the nodes, as for `sage-did`, instead of the name of a preset |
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
  | `-tls-cert`, `-tls-key` (`serve`) | new |
  | `-unsigned-headers` | new; default `Accept,Mcp-Protocol-Version,Mcp-Session-Id` |
  | `-key`, `-key-format` | gone; `sage-crypto import` puts a JWK or PEM file into the store |
  | `-keyid` | gone; it is always the DID |
  | `-rpc`, `-registry` | gone; they are in the file of `-network` |
  | `-negative-cache-ttl` | gone; a failed lookup is not cached |
  | `-authority` (`serve`) | gone; use `-origin` |

  A flag that is gone is an error that says what to do, as is an argument that is
  not a flag.

  Library packages:
  - `resolve`: `KeyResolver`, `Cached`, `DIDOptions` and
    `Static.ResolvePublicKey` are gone, and a resolver is a `did.KeyResolver` of
    the core. `Static` no longer resolves; `Static.Restrict` narrows a resolver.
    `Static.Add` takes a `did.DID` and a `crypto.PublicKey` of the core.
    `NewCached` and `NewDID` have other parameters. `ParseDID`, `LoadNetwork`,
    `CheckKey`, `Traced` and `ErrKey` are new.
  - `keyfile`: `Load` returns a `crypto.Signer` of the core. `Source` has
    `StorageDir`, `DID`, `KeyID` and `PassphraseFile`; `File` and `Format` are
    gone, as are the functions `Signer`, `Algorithm` and `KeyID`.
  - `verify`: `Options` has `Agent`, `Origin`, `Plaintext` and `UnsignedHeaders`
    instead of its old fields. `Middleware` and `ReverseProxy` also return an error.
  - `sign`: `Transport` and `Components` are gone; use `httpwire.NewTransport` of
    the core. `ForwardProxy` takes `Options` and also returns an error.
