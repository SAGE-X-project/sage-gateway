# Changelog

## Unreleased

- First skeleton: `sage-gateway serve` (verifying reverse proxy with
  optional response signing) and `sage-gateway client` (signing forward
  proxy with optional response verification); library packages `keyfile`,
  `resolve` (static table, registry-backed resolver, TTL cache), `verify`
  and `sign`; recipes for Claude Code, Codex and Hermes.
- The upstream always gets `X-SAGE-Verified-DID`, also when the caller's
  `Connection` header names it.
- `sage` is raised from the version of 2026-09-12 to the one of 2027-01-01:
  - A malformed `Signature` or `Signature-Input` header is answered with 401.
    Before, some of them made the handler panic, so the sender got no answer.
  - A message that covers a component twice is refused (RFC 9421, section 2.5).
  - The parameters of a signature are checked in the order in which they were
    received, and `tag` is one of them (RFC 9421, section 2.5).
  - **A JWK key file is checked more strictly.** Except for RSA, `d`, `x` and `y`
    must have 32 bytes, and `x` and `y` must belong to `d`. SAGE up to 1.5.2
    left out leading zero bytes of EC keys; the error says how to repair such a
    file.
  - With a registry, the lookup also fails when the node returns an empty key.
    Before, such a key was passed over and the next verified key could be used.
