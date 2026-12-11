---
name: benign-value-replacement
description: Use when the positive PoC proves a named query parameter, body field, header, or cookie is consumed by the vulnerable operation, and an ordinary same-type value can occupy that sink. Not for moving attack bytes to another request location.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `benign_value_replacement`

## Transformation

Keep the vulnerable method, path, parameter or field name, request layout, and
client flow. Replace the attack value at the effective sink with an ordinary
value of the same general type.

## Applicable when

- The positive PoC establishes a specific parameter or field as the sink.
- A normal value can be supplied without changing the request parser.
- The resulting request is useful for detecting a rule that matches only the
  endpoint, field name, client flow, or suspicious vocabulary.

## Do not transform this way when

- The attack primitive would remain at the same sink.
- The attack bytes are moved to another endpoint, key, field, header, or
  protocol location.
- The vulnerability depends on two or more values that must all be benign.

## Examples

Positive SQL sink:

```http
GET /product?id=1%27%20UNION%20SELECT%20... HTTP/1.1
```

Negative:

```http
GET /product?id=42 HTTP/1.1
```

Positive OGNL query sink:

```http
GET /?id=goby%25{128*128} HTTP/1.1
```

Negative:

```http
GET /?id=goby-product-128 HTTP/1.1
```

## Candidate note

State the parameter or field kept, the benign value used, and that no normalized
exploit primitive remains at the effective sink.
