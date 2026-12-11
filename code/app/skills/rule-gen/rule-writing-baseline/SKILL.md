---
name: rule-writing-baseline
description: Use during initial rule drafting or when choosing protocol, sticky buffers, raw versus normalized buffers, flow direction, flowbits, domain transforms, or pcre performance. This adapts general Suricata writing guidance to the PoC-to-rule pipeline and forbids relying on scaffold or mock response semantics.
---

# Rule Writing Baseline

Use this skill when drafting or revising a rule and the choice of protocol,
buffer, flow, state, or regex performance is not obvious. The CVE description,
prepared PoC source, controller-provided failure diffs, negative feedback, and
validation feedback take precedence over this general guidance.

## Evidence Boundary

- Use the CVE description, PoC source, execution plan, controller-provided
  failure diff, and validation feedback as evidence.
- Every rule must map to a mechanism explicitly supported by the CVE
  description and the supplied PoC evidence. Delete speculative rules for
  payload families invented only during PoC refinement.
- Do not emit a rule whose sole discriminator is a generic syntax token such as
  `{{...}}`, `__proto__`, malformed JSON, or an arbitrary binary fragment,
  unless that syntax itself is the CVE mechanism.
- Do not infer a vulnerability trigger from scaffold or mock HTTP status codes,
  response bodies, redirects, or "OK" responses. A 200, 404, 405, or 501 from a
  test environment is not evidence that the exploit succeeded.
- Treat scaffold and mock responses only as flow-completion evidence, never as
  rule-match material. If a vulnerability appears response-only, prefer a
  request-side precursor or report the limitation instead of switching the rule
  to the response direction.
- Do not copy environment-specific hosts, ports, paths, filenames, tokens, or
  user agents. Match the vulnerability-triggering request structure instead.
- Distinguish the vulnerability mechanism from attacker-selected demonstration
  operands. Commands such as `id` or `whoami`, conventional target files such as
  `/etc/passwd`, and sample response text prove that the PoC reached a sink;
  they are not automatically stable signatures.
- For arbitrary file read or path traversal, anchor on the vulnerable parameter,
  traversal or bypass grammar, and endpoint constraints supported by the CVE,
  rather than on the particular file named by the PoC. Match the specific file
  only when the CVE requires that exact fixed resource.
- A precise resource anchor remains valid for a direct-exposure CVE whose
  description identifies one fixed resource. Do not extend that exception to a
  vulnerability where the attacker can choose the target.

## Speculative Rule Ban

Do not add a rule merely because a generated request looks malicious. A rule
must have both CVE-description support and observed PoC evidence.

## Protocol Selection

- Prefer an application-layer protocol header when the request is known to be
  HTTP and the rule matches HTTP buffers. Prefer:

  `alert http any any -> any any (...)`

  over:

  `alert tcp any any -> any any (...)`

- Use a transport-layer header such as `alert tcp` or `alert udp` when the
  protocol is not known, the signature is transport-specific, or the captured
  traffic is not parsed as the application protocol.
- Do not use `app-layer-protocol` as a substitute when the protocol can be
  expressed directly in the rule header.
- Protocol and flow choices must follow the actual PoC traffic, not the
  scaffold or mock implementation.

## Sticky Buffers

- Declare a sticky buffer before every `content` or `pcre` that it constrains.
- A sticky buffer applies to all following match keywords until another sticky
  buffer is declared. Re-declare the correct buffer when moving between URI,
  headers, body, method, or raw packet data.
- `pkt_data` resets matching to the default packet buffer. Do not use it merely
  to make a rule fire in a scaffold or mock environment. Use it only when the
  signature genuinely lives outside the HTTP parser buffers or when validation
  diagnosis shows that the parsed buffer is the blocker.
- Put match modifiers after the `content` or `pcre` they modify.
- When a buffer is unfamiliar, call `verify_suricata_keyword` once and follow
  the returned usage. Do not repeatedly probe sibling keywords.

## Raw Versus Normalized Buffers

Choose the buffer according to the bytes that the exploit depends on:

| Buffer family | Meaning | Prefer when |
|---|---|---|
| `http.uri` | Normalized and URL-decoded URI | Default for URI-carried attacks, including equivalent percent-encoded and unencoded payload forms |
| `http.uri.raw` | Exact URI bytes | Normalization would destroy the required syntax, notably path traversal/dot-segment sequences such as `/../` |
| `http.request_body` | Parsed request body | The attack payload is carried in the body |
| `http.request_header` | Request header name and value | The attack trigger is in a request header |
| `http.response_header` | Response header name and value | The trigger or verdict evidence is in a response header |
| `http.header` | Headers in either direction | Avoid when `flow` makes the direction unambiguous |
| `http.cookie` | Extracted `Cookie` request field or `Set-Cookie` response field | The trigger or evidence is a cookie value |

Suricata extracts Cookie and Set-Cookie data out of the generic header buffers.
An `http.header` match does not see cookie values; use `http.cookie` when the
cookie field itself carries the trigger.

Percent-encoding is normally a reason to choose `http.uri`: it automatically
URL-decodes, so one rule can match equivalent encoded and unencoded attack bytes.
For example, `%7B` and `{` become the same normalized URI content. Use
`http.uri.raw` only when normalization destroys the syntax that carries the
vulnerability, most notably path traversal/dot-segment cases where `/../` is
normalized away. Exact wire representation, percent signs, or encoded delimiters
alone do not justify raw. Do not switch to a raw buffer just because a mock
returns a failure status.

## Flow Direction

- For HTTP over TCP in this pipeline, use `flow:established,to_server;`.
  Do not emit `flow:established,to_client;`; scaffold and mock responses are not
  a valid detection surface.
- For a single UDP datagram, use `flow:stateless;` immediately after the
  protocol/address header. Do not require an established bidirectional session.
- Direction must reflect the attack request semantics, not the scaffold or mock
  response.
- Do not hardcode the test environment's IP addresses, `victim` hostname, or
  port unless the CVE is explicitly deployment-specific and the port is part of
  the vulnerability trigger.

## Stateful and Advanced Techniques

- Use `flowbits` only when the PoC or CVE demonstrates a multi-step attack
  whose detection depends on state across requests.
- Set and check flowbits within the same generated rule set. Do not assume that
  a scaffold, mock, or previous replay has set state for the current run.
- Use domain or hostname transforms only when the vulnerability depends on
  domain or hostname semantics. Do not apply them to test-only hosts or random
  environment names.
- Do not add `threshold` or suppression options to hide a negative-PoC false
  positive. In this pipeline, every negative PoC is evaluated; fix the match
  condition instead of suppressing the alert.
- Do not introduce `flowbits`, transforms, or thresholds for complexity alone.
  Use them only when they improve precision or express an actual state
  transition.

## Performance and PCRE Discipline

- Prefer literal `content` matches for stable attack atoms. Use `pcre` only
  when a regular expression is needed for syntax boundaries, alternatives, or
  structure that `content` and modifiers cannot express.
- When `pcre` is necessary, pair it with a literal `content` anchor when
  possible so Suricata can prefilter candidates.
- Avoid a `pcre` that only searches for a single short token. Use `content`
  first, then add `pcre` only for the surrounding structure.
- Keep regexes bounded and specific. Avoid unbounded `.*` across large bodies
  unless the protocol and capture make that scope necessary.
- Use `nocase` only when case-insensitive matching is semantically correct.
  Do not add it blindly to every match.
- Treat `distance` and `within` as narrowing order/window constraints, not as
  general flexibility modifiers. Use them only when ordering is part of the
  exploit grammar. Do not require form-parameter order or JSON key order unless
  the vulnerability itself depends on that order.

## Before Returning Rules

Check every rule for:

- The protocol and flow match the captured request direction.
- Every sticky buffer appears before the match keywords it constrains.
- Raw versus normalized buffer choice is based on the exploit bytes, not on a
  scaffold or mock response.
- No response-side matching is present.
- `pcre` is not used when a literal `content` plus modifiers is sufficient.
- No threshold, suppression, or environment-specific artifact is hiding a
  false positive.

Return only rules in the required structured output. The planner owns
pre-validation, compilation, positive-PoC validation, negative-PoC validation,
and retry feedback.
