---
name: content-type-boundary
description: Use when the server's vulnerable parser is selected by Content-Type, and sending the same body-like or serialized bytes under a media type that the endpoint does not consume demonstrably prevents parsing. Not when the framework sniffs the body or parses it through a parser-independent path.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `content_type_boundary`

## Transformation

Keep the body bytes or serialized-looking shape but send them under a media type
that the vulnerable endpoint treats as opaque or rejects before reaching the
vulnerable parser.

## Applicable when

- The positive PoC proves that the endpoint selects the vulnerable parser from
  `Content-Type`.
- The alternate media type is not sniffed or reparsed into the vulnerable format.

## Do not transform this way when

- The framework sniffs the body and chooses the same parser.
- Another code path copies the body into the vulnerable sink regardless of media
  type.
- Only the `Content-Type` token changes while the body is still parsed normally.

## Examples

- XML-looking bytes are sent as `text/plain` to an endpoint that parses only
  `application/xml`.
- JSON-looking bytes are sent under a media type the endpoint treats as an opaque
  audit payload.

## Candidate note

State the original media type, the parser boundary, the alternate media type, and
the evidence that the vulnerable parser no longer consumes the body.
