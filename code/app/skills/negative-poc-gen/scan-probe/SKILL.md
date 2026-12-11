---
name: scan-probe
description: Use when a non-weaponized discovery, version, health, or endpoint-existence request against the same product or endpoint family is useful for detecting rule over-breadth. The request must contain no exploit primitive. Not for a state-changing request disguised as a probe.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `scan_probe`

## Transformation

Replace the exploit request with a benign reconnaissance request. Preserve the
same product, host, endpoint family, or safe headers where useful, but remove all
attack payloads and exploit-specific protocol abuse.

## Applicable when

- The positive PoC contains pre-checks, endpoint discovery, health checks, version
  checks, or other traffic that resembles reconnaissance.
- A realistic scanner request can test whether the rule alerts on ordinary
  product traffic.

## Do not transform this way when

- The probe still carries the injected query, body, forged credential, gadget, or
  attack syntax.
- The probe completes a state-changing privileged action.
- The request shares too little surface with the positive to test the rule's
  actual over-breadth.

## Examples

- `HEAD /` health probe.
- `GET /login` without a forged credential.
- `OPTIONS /api/import` without the exploit body.
- A version endpoint that does not include the vulnerable parameter.

## Candidate note

State the product or endpoint surface kept, the probe purpose, and the exploit
components removed.
