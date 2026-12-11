---
name: vocabulary-interference
description: Use when an IDS rule may be overfitting to security vocabulary such as admin, passwd, union, eval, onerror, or __proto__, and those tokens can remain only as harmless data outside the effective sink. Not for preserving the same dangerous token in its original exploit role.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `vocabulary_interference`

## Transformation

Keep threat-looking words or identifiers, but place them in ordinary data
positions where they do not form the vulnerability primitive and do not reach
the effective sink.

## Applicable when

- The suspicious token is useful for testing false positives based on vocabulary.
- The request can carry that token as display text, documentation, a product
  label, a harmless enum, or another non-consumed value.
- No structural exploit primitive reaches the vulnerable operation.

## Do not transform this way when

- The token remains in the original sink with its exploitable role.
- Another equally dangerous token is substituted without removing the primitive.
- The application uses the chosen field in the vulnerable operation.

## Examples

- A product description contains `passwd` while no file-read parameter is used.
- A benign sort label contains `union` while no SQL breakout occurs.
- An inert metadata field contains `onerror` but no HTML rendering sink is reached.

## Candidate note

State the retained vocabulary, its harmless request position, and why it does not
form the exploit primitive.
