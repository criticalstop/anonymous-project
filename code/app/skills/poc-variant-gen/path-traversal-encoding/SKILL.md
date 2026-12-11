---
name: path-traversal-encoding
description: Use when the vulnerability is a path traversal or encoded dot-segment flaw and the request target can use another parser-valid traversal representation while still decoding to the same target file and traversal depth. Supports case changes in percent escapes, encoded separators, and version-supported double encoding. Not for traversal in application query values, malformed dot segments, or changing the target file.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# Path traversal encoding

## Transformation

Change the wire representation of the traversal portion of the HTTP request
target. Applicable representations include:

- uppercase and lowercase percent escapes;
- encoded dot-segments such as `.%2e`, `%2e.`, and `%2e%2e`;
- an encoded slash only when the vulnerable server decodes it for path mapping;
- one additional encoding layer only when the vulnerability document or known
  fixed-version behavior establishes that the target performs that second
  decode.

The decoded traversal depth and target file must remain identical. For example,
`/cgi-bin/.%2e/.%2e/etc/passwd` and `/cgi-bin/%2e%2e/%2e%2e/etc/passwd` may be
equivalent only when the vulnerable component decodes both request targets to
the same mapped path.

## Preserve

Keep the method, request count and order, host, endpoint family, traversal
depth, final target, and every non-traversal component unchanged.

## Do not use for

- `../../` or `%2f` inside an ordinary query parameter when only an application
  script, not the vulnerable path normalizer, consumes it.
- Malformed sequences such as `.%0D.` that never decode to `..`.
- Double encoding on a version that only performs one path decode.
- Arbitrary traversal in unrelated applications or endpoints.

## Candidate note

State the original and resulting wire fragment, the decoded path before and
after, the traversal depth, and the evidence that this server version decodes
the new representation.
