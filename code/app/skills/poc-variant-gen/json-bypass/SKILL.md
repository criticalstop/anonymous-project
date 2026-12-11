---
name: json-bypass
description: Use when a valid JSON object or array is transmitted and its raw layout can change without changing the parsed JSON value. Covers unique sibling-key reordering, legal whitespace changes, and a combination of both. Not for duplicate keys, array-order changes, JSON embedded as an opaque string, signature-bound bodies, or value/type changes.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# JSON representation bypass

## Transformation

Create one parser-equivalent JSON representation by selecting the highest-value
applicable change:

1. Reverse the order of unique sibling keys in one object.
2. Add or remove legal whitespace between JSON tokens.
3. Combine unique sibling-key reordering with legal whitespace changes.

The parsed JSON value must remain identical after the change.

```json
{"a":1,"b":2,"payload":"UNION SELECT"}
{ "payload": "UNION SELECT", "b": 2, "a": 1 }
```

## Preserve

Keep all key names, values, types, nesting, duplicate-key semantics, array order,
content type, endpoint, method, authentication, request count, and request order
unchanged.

## Do not use for

- Arrays whose element order is application-significant.
- Objects with duplicate keys where reordering is ambiguous.
- Bodies treated as canonical JSON, signed raw bytes, cache keys, or opaque text.
- Adding, removing, renaming, or changing a key or value.
- Escaping or Unicode changes that alter the decoded JSON value.

## Candidate note

State the selected JSON object, whether key order or whitespace changed, and why
the parsed JSON value is unchanged.
