# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting for this repository:
https://github.com/SAGE-X-project/sage-gateway/security/advisories/new

Include the mode (`serve` or `client`), the flags without any key, the commit, a
reproduction, and the impact you see. You will receive an acknowledgement within
5 business days. We aim to publish a fix and an advisory within 90 days of the
report; if a fix takes longer we will tell you why and agree a disclosure date
with you.

## Supported versions

There is no release yet. Fixes go to `main` only.

## Scope

- The gateway: `cmd/` and `pkg/`
- The CI workflows of this repository

The gateway checks and makes signatures with the library
[sage](https://github.com/SAGE-X-project/sage/security/advisories/new). If you do
not know which of the two has the problem, report it here and we pass it on.

## Credit

Credit is given to reporters unless they ask otherwise.
