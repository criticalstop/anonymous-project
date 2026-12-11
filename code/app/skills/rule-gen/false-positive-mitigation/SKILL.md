---
name: false-positive-mitigation
description: Use when validation feedback reports a False Positive — the generated rule alerted on a benign NEGATIVE PoC that it should not match. The previous rule was too generic, matched the wrong buffer, or keyed on vocabulary instead of the exploit's structural syntax. Narrow the rule to target only the real attack trigger.
license: Apache-2.0
metadata:
  author: sheep
  version: "2.0"
---

# False Positive Mitigation

A False Positive means your rule fired on a **benign** (NEGATIVE) PoC. The rule is too broad: it matched something the negative PoC shares with the positive PoC, rather than the part that is actually malicious.

The fix is always to **narrow** the rule toward the specific exploit syntax. Do not blindly delete keywords — first diagnose *why* the false positive happened, then apply the matching technique below.

## 1. Diagnose the root cause first

A false positive is almost always one of these five root causes. Identify which one applies to your rule before rewriting:

| # | Root cause | Symptom | Fix |
|---|---|---|---|
| 1 | **Wrong buffer** | Rule matches bytes in the wrong HTTP field, or a normalized buffer where raw was needed | Reposition the sticky buffer (see §2) |
| 2 | **Single weak indicator** | One common token (`updatexml`, `/admin`, `%27`) alone triggers | Require multiple co-occurring indicators (§3) |
| 3 | **Missing structural breakout** | Rule ignores quotes/brackets/operators that make the payload an attack | Match the enclosing syntax (§4) |
| 4 | **Missing a real structural dependency** | A constraint that the vulnerability genuinely requires is absent | Add the actual dependency; use `distance`/`within` only when order is part of the exploit grammar (§5) |
| 5 | **No syntax boundary** | Word match fires even when it is not a function call / expression | Use a bounded syntax match; choose `pcre` only when it is the clearer representation (§6) |

When unsure which buffer a flagged rule uses, call `verify_suricata_keyword("<buffer>")` to read its exact semantics (raw vs normalized, request vs response, which field it inspects).

## 2. Correct the sticky buffer

The most general cause: the `content`/`pcre` is inspected against the wrong bytes.

- Put each match in the field the exploit actually lives in — `http.uri` / `http.uri.raw`, `http.request_body`, `http.request_header` for request headers, `http.response_header` for response headers, `http.cookie`, `http.method`, etc. Use ambiguous `http.header` only when both directions are intentional.
- Be aware of the **raw vs normalized** family: several buffers have a `.raw` counterpart that inspects the exact wire bytes while the base buffer is normalized (percent-decoded, case-folded, dot-segment-collapsed). Choose deliberately:

| Normalized buffer | Raw counterpart | When raw is required |
|---|---|---|
| `http.uri` | `http.uri.raw` | Path-traversal dot-segments `/../`, `/./`, `%2e%2e%2f` |
| `http.host` | `http.host.raw` | Case-sensitive host bytes |
| `http.header` | `http.request_header` / `http.response_header` | Direction-specific parsing with `flow` |

If the exploit is in the body but the rule matched a generic payload buffer, change `content:"x";` to `http.request_body; content:"x";`. A sticky buffer binds **all subsequent** matches until the next sticky — reposition it so the right bytes are searched.

## 3. Require multiple co-occurring indicators

A single weak token is the classic false positive. Match several distinct attack elements from the positive PoC in the same buffer, e.g. the vulnerability point + the prerequisite + the attack behavior:

```suricata
# too weak: matches any request containing updatexml
content:"updatexml";

# stronger: account= + quote breakout + updatexml in the same body
http.request_body; content:"account="; content:"%27"; content:"updatexml"; nocase;
```

## 4. Match the structural breakout

Exploits must break out of a data structure (SQL quotes, JSON fields, shell commands). Match those breakout bytes so a benign word alone cannot trigger:

```suricata
content:"' AND"; pcre:"/['\"]\s*(AND|OR|UNION)/i";
```

## 5. Enforce relative order only when it is semantic

`distance` and `within` are narrowing order/window constraints. They are not
generic flexibility modifiers.

Use them when the vulnerability itself requires syntax to occur together or in
order, for example a function call followed by an execution argument or a
parser primitive followed by its required closing delimiter:

```suricata
content:"updatexml"; content:"concat"; distance:0; within:20;
```

Do not use them merely because a negative PoC differs in form parameter order,
JSON key order, whitespace, or an equivalent encoding representation. Those
changes normally leave the server-side semantics unchanged, so a negative PoC
that differs only in one of those ways is not a valid boundary.

## 6. Enforce syntax boundaries when needed

A bare word match fires even when the word is not used as an attack construct.
The model decides whether the boundary is best expressed with `content` plus
modifiers or with `pcre`. Use `pcre` only when it is the clearer or more
expressive representation.

```suricata
# word anywhere
content:"updatexml";

# only as a function call (pcre chosen by the model)
pcre:"/updatexml\s*\(/i";
```

## Final step

Identify exactly what the NEGATIVE PoC shares with the POSITIVE PoC, and what
structural difference makes the positive malicious. Rewrite the rule to key only
on that structural difference and return it through the structured output. The
planner owns pre-validation and Suricata validation. Do not return a rule that
still matches the negative PoC.
