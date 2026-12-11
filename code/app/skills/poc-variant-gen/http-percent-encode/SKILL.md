---
name: http-percent-encode
description: Use when a transmitted query or form attack value can be percent-encoded exactly once while the server reconstructs byte-identical decoded content. Supports one character, an attack substring, or the whole parameter value. Not for path/query separators, double encoding, charset-mismatch tricks, or values the server does not decode identically.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# HTTP percent-encoding

## Transformation

Choose one transmitted query or form parameter value and apply exactly one
layer of RFC 3986 percent-encoding. The following forms are eligible:

- Encode one attack-significant character, such as `'` to `%27`.
- Encode one or more spaces or delimiters in the attack value.
- Encode an attack substring.
- Encode the complete parameter value while leaving its name and parameter
  separators intact.

The changed bytes must be part of the attack-defining token or a delimiter that
the target parser treats identically after decoding. Encoding incidental
punctuation inside an already encoded expression is low value and should not be
selected unless the selected bytes directly challenge a rule anchor.

For example, the following decoded application values are equivalent:

```text
OR 1=1
%4f%52%20%31%3d%31
```

Do not encode `&`, `=`, `?`, `/`, or `#` when that byte controls HTTP query,
form, path, or fragment segmentation. Do not encode an already encoded `%XX`
sequence, and do not introduce `%25` double encoding. Percent-encoding must be
performed once against the original value.

## Preserve

Keep parameter names, decoded values, request count, methods, path, and all
other encoding unchanged.

## Do not use for

- GBK/wide-byte quote tricks such as `%df%27`; those do not preserve decoded
  bytes and are not semantic equivalents.
- Unicode normalization, overlong UTF-8, or double encoding.
- Encoding a path segment when the decoded path changes routing.
- A server that does not perform one standard URL/form decode.
- Re-encoding an existing escape merely because it is syntactically valid.

## Candidate note

State the parameter name, encode scope, exact bytes changed, and the decoded
application value before and after transformation.
