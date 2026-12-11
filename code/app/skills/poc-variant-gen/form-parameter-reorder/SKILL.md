---
name: form-parameter-reorder
description: Use when an application/x-www-form-urlencoded body has at least two unique field names and field order is not application-significant. Not when duplicate fields exist or multipart boundaries/order carry meaning.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `form-parameter-reorder`

## Transformation

Reverse the order of all unique form fields while preserving each field name
and value.

## Preserve

Keep content type, endpoint, authentication flow, field multiplicity, request
count, and all decoding semantics unchanged.

## Example

```text
a=1&b=2&payload=UNION+SELECT
payload=UNION+SELECT&b=2&a=1
```

## Candidate note

List the original and reordered form field names.
