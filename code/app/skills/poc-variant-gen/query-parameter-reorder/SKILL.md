---
name: query-parameter-reorder
description: Use when a query string has at least two unique parameter names and application semantics do not depend on their order. Not when duplicate keys exist or the vulnerability evidence says the first/last occurrence is significant.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `query-parameter-reorder`

## Transformation

Reverse the order of all unique query parameters while preserving every name
and decoded value.

## Preserve

Keep the normalized path, parameter multiplicity, values, headers, method, and
request count unchanged.

## Example

```text
/search?a=1&b=2&q=UNION%20SELECT
/search?q=UNION%20SELECT&b=2&a=1
```

## Candidate note

List the original and reordered query parameter names.
