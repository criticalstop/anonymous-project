---
name: dead-syntax
description: Use when the vulnerability requires a structural grammar such as a quote breakout, balanced delimiters, executable tag, operator sequence, or serialized gadget, and that grammar can remain at the original location but become malformed or inert after normalization. Not for merely prefixing, wrapping, or re-encoding a valid trigger.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `dead_syntax`

## Transformation

Keep the original request location and much of the payload vocabulary, but break
the grammar that makes the input exploitable. The application or parser may still
receive suspicious-looking data, but it cannot form the exploit primitive.

## Applicable when

- The vulnerability depends on paired syntax, a closing delimiter, a valid tag,
  a valid expression, an operator sequence, or a serializable gadget.
- Malformed or inert syntax can reach the same parser without being normalized
  back into a valid exploit.

## Do not transform this way when

- The parser repairs, strips, or ignores the malformation and reconstructs the
  original trigger.
- A wrapper or prefix is discarded before parsing.
- Only a value, command, or encoding changes while the grammar remains valid.

## Examples

- SQL: remove or escape the closing quote so the would-be operator remains inside
  a string literal.
- XSS: emit `<<script>` or an unclosed tag that the browser does not execute.
- Template injection: use an unmatched delimiter or escaped braces so no valid
  expression is evaluated.
- Deserialization: retain a serialized-looking envelope but replace the gadget
  class or type with an inert type that cannot execute the chain.

## Candidate note

State the grammar that was broken, the normalization boundary considered, and
why the vulnerable parser can no longer form the exploit primitive.
