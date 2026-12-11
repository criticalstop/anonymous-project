---
name: auth-state
description: Use when authentication, session state, role, or privilege is a precondition for reaching the vulnerable operation and that state can be removed, invalidated, or downgraded. Not for forging another live privileged credential or completing the same state-changing vulnerability with a changed value.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `auth_state`

## Transformation

Keep the endpoint and useful request layout but remove or downgrade the
authentication or authorization state required to reach the vulnerable behavior.

## Applicable when

- Authentication or privilege is a precondition, not the vulnerability itself.
- An anonymous, invalid, expired, or ordinary-user state demonstrably cannot
  reach the vulnerable operation.

## Do not transform this way when

- The candidate forges another live privileged credential.
- The same state-changing operation still completes with a different value.
- Authentication bypass is the vulnerability and the candidate only changes the
  forged token value.

## Examples

- Replace an administrator session with no session against an endpoint that
  rejects anonymous requests.
- Replace a privileged token with an ordinary user's token where the vulnerable
  action requires administrator access.

## Candidate note

State the original privilege precondition, the downgraded state used, and why it
cannot reach the vulnerable action.
