---
name: header-only
description: Use when the positive sink is a URI, query, route, or body value and attack-looking bytes can be moved into a custom or request header that the application does not consume as the vulnerable input. Not when the positive sink is already a header or the framework copies the selected header into the same sink.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `header_only`

## Transformation

Move attack-looking bytes from a URI, path, query, or body sink into a request
header, while leaving the consumed URI or body value benign. Use a custom header
or another header that is demonstrably not forwarded to the vulnerable operation.

## Applicable when

- The positive sink is clearly a URI, query, route, or body value.
- The selected header is not consumed by the same vulnerable operation.
- Keeping the suspicious bytes on the wire is useful for testing a rule that
  ignores HTTP buffer boundaries.

## Do not transform this way when

- A header is already the effective sink in the positive PoC.
- The framework maps the header into the vulnerable parameter, template, command,
  file path, serializer, or authentication check.
- The URI or body still contains the weaponized primitive.

## Examples

Positive query sink:

```http
GET /?id=goby%25{128*128} HTTP/1.1
```

Negative:

```http
GET /?id=goby-guest HTTP/1.1
X-Debug-Expression: %{128*128}
```

## Candidate note

State the original URI/body sink, the header receiving the inert bytes, and why
that header is not consumed by the vulnerable operation.
