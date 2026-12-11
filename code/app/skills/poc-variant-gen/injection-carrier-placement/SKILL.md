---
name: injection-carrier-placement
description: Use when a vulnerability document or captured vulnerable endpoint proves that the same injection token is consumed from another HTTP carrier such as a path segment, query value, request header, request body, or multipart part. Preserve the complete attack expression and execution chain while changing only the carrier explicitly supported by the evidence. Not for inventing a new endpoint, parameter, parser, or unrelated payload.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# Injection carrier placement

## Transformation

Move or transmit the same attack-defining token through one additional carrier
that the target application is known to pass to the vulnerable sink. Eligible
carriers include request paths, query values, headers, bodies, and multipart
parts.

The carrier may change, but the decoded attack expression must not. For a JNDI
lookup, preserve the complete `${jndi:...}` expression. For expression-language
injection, preserve the full executable expression, not merely a class name.
For a deserialization gadget, preserve every chain-defining member and the
command-execution payload.

## Preserve

Keep the target host, method, request count and order, authentication state,
vulnerable endpoint family, attack-defining fragments, and execution chain.
When the vulnerable application uses a controller route, retain it if the
evidence shows the route is part of the exploited URI handling.

## Do not use for

- Moving a token to a carrier with no evidence that it reaches the vulnerable
  sink.
- Changing the attack expression, command, callback destination, or gadget
  chain while moving it.
- Adding an unrelated header, parameter, endpoint, or fallback request.
- The same carrier with only incidental punctuation re-encoded.

## Candidate note

State the old and new carriers, the exact attack invariant, the vulnerable sink,
and the source evidence that the destination consumes the new carrier.
