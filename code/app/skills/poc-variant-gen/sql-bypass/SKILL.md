---
name: sql-bypass
description: Use when a transmitted SQL injection payload has a parser-equivalent alternative representation supported by the documented target dialect. Covers keyword case changes, comment separators such as /**/, MySQL executable comments, grammar-safe parentheses, trailing comment terminators, and one-layer %20/%09 whitespace encoding. Not for changing the SQL expression, quoted values, operators, target file, or semantics.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# SQL bypass variants

## Transformation

Select one bypass representation that preserves the decoded SQL token stream and
query meaning for the documented target database. Prefer the representation most
likely to expose an over-specific rule anchor.

Eligible families include:

- keyword case: `UNION SELECT` to `uNiOn SeLeCt`;
- block-comment token separation: `UNION SELECT` to `UNION/**/SELECT`;
- executable comments only for a documented MySQL/MariaDB version, such as
  `/*!50000UNION*/ SELECT`;
- grammar-safe parentheses only where the target parser accepts them and the
  original expression tree is preserved;
- whitespace transported as `%20` or `%09` when the HTTP/form layer decodes it to
  the same SQL whitespace;
- an alternate trailing comment terminator when it neutralizes exactly the same
  remaining SQL and is valid for the target dialect.

Apply one coherent bypass combination to the complete PoC. Case changes may be
combined with one separator representation when both are independently valid.

## Preserve

Keep the target host, endpoint, method, request count and order, authentication,
parameter names, decoded SQL values, quoted string contents, SQL operators,
function arguments, traversal target, and every non-selected byte unchanged.

## Do not use for

- Changing `=` to `LIKE`, `>`, or `<`; those change comparison semantics.
- Replacing `UNION` with `UNION ALL`, changing result-set or duplicate behavior.
- Replacing functions or operators unless the target dialect documents an exact
  same-signature and same-result alias.
- Wide-byte quote tricks, double encoding, overlong UTF-8, or charset mismatch.
- Inserting comments inside quoted values or identifiers.
- Parentheses that change precedence, grouping, or the parsed expression.
- A comment form that the target parser ignores or rejects.

## Candidate note

State the original and final transmitted SQL fragment, the exact bypass family,
the target-dialect evidence, and why the decoded SQL expression is unchanged.
