---
name: sink-boundary
description: Use when attack-looking bytes can remain on the wire but move to a different endpoint, query key, body field, header, or protocol location that does not reach the positive PoC's effective sink. Requires PoC or vulnerability evidence that the new location is not consumed by the same operation. Not for changing only a value or encoding at the original sink.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `sink_boundary`

## Transformation

Keep the attack-looking syntax on the wire, but remove it from the effective
vulnerable sink. Preserve enough of the method, path, request layout, or product
surface to remain a near-miss.

For a named query-parameter sink, the preferred HTTP form is the same method and
path with the same attack token moved to a different query key.

## Applicable when

- The positive PoC establishes a named parameter, field, header role, endpoint,
  or protocol location as the effective sink.
- Evidence does not show that the new location also reaches the same operation.
- The candidate tests whether the IDS rule keys on the sink boundary rather than
  attack-looking text anywhere in the request.

## Do not transform this way when

- The vulnerability documentation says all parameters, fields, or headers are
  processed by the same sink.
- The new location is also copied into the vulnerable query, command, template,
  file path, redirect, fetch operation, or serializer.
- The only change is value, encoding, quoting, parameter order, or whitespace at
  the same sink.

## Examples

### Named query-parameter boundary

This example applies only when the positive PoC proves `id` is the effective
query sink and evidence does not show that every query parameter is evaluated.

Positive:

```http
GET /?id=goby%25{128*128} HTTP/1.1
```

Negative:

```http
GET /?view=goby%25{128*128} HTTP/1.1
```

The attack token remains on the wire, but it is no longer in the established
`id` sink.

### Other sink boundaries

- A server-side fetch URL moves from `target_url` to a logging-only field.
- A shell command moves from an executed `cmd` field to an audit field that is
  rendered only as plain text.
- A serialized gadget stays in a request section that the target serializer does
  not deserialize.

## Candidate note

State the original effective sink, the new non-triggering location, the evidence
supporting that boundary, and the attack syntax retained on the wire.
