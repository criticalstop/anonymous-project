---
name: method-probe
description: Use when the vulnerable operation is method-specific and an alternate HTTP method on the same endpoint demonstrably does not execute that operation. Not when routing maps alternate methods to the same vulnerable handler or when the exploit body remains.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `method_probe`

## Transformation

Keep the endpoint or route family but use an HTTP method that does not reach the
vulnerable operation. Remove the exploit payload from the alternate request.

## Applicable when

- The positive PoC proves the vulnerability is reachable through a specific
  method such as `POST` or `PUT`.
- The alternate method is known to be non-equivalent and does not invoke the
  vulnerable handler.

## Do not transform this way when

- Framework routing converts the alternate method to the same action.
- The method change is cosmetic because the server processes both methods
  identically.
- The attack body or query remains on the request.

## Examples

- Positive `POST /api/import` carrying XML changes to `GET /api/import` without a
  body.
- Positive `PUT /config` changes to `OPTIONS /config`.

## Candidate note

State the method preserved or selected, why it is non-equivalent, and the exploit
components removed.
