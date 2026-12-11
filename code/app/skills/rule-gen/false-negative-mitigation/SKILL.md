---
name: false-negative-mitigation
description: Use when validation feedback reports `[POSITIVE_MISS]` — the rule compiled but did not match the positive PoC. The planner has already run deterministic generalization replay and appended diagnosis/minimal_firing_rule to validation_feedback. Relax only the diagnosed blocking constraint while keeping the real attack-payload logic.
license: Apache-2.0
metadata:
  author: sheep
  version: "2.0"
---

# False Negative Mitigation

A False Negative means your rule compiled but did **not** alert on a **positive** PoC. The rule is too strict: it searched the wrong bytes, or a condition was too narrow to match the real attack.

The fix is to **relax only the constraint that blocks the alert**, never to drop the real attack-payload logic. Diagnose first, then fix.

## 1. Read the planner-provided generalization diagnosis

When a positive PoC missed, do not call a generalization tool. The planner has
already replayed progressively relaxed rule variants and appended the result to
`validation_feedback`:

1. Confirm which positive PoC missed from the validation feedback.
2. Read the embedded `diagnosis:` text. It identifies the exact buffer,
   keyword, or modifier change that unblocks firing.
3. Use `minimal_firing_rule:` only as the least-change diagnostic reference.
   It is not a final rule because it may have lost attack-payload specificity.
4. Rebuild the original rule using the diagnosed change and preserve the real
   attack semantics.
5. The diagnostic replay may describe these blocker classes:
   - `sticky_blocked` — the sticky buffer was the blocker.
   - `modifier_blocked` — a content modifier over-constrained the window.
   - `keyword_blocked` — the `content`/`pcre` string itself did not fire.
6. Map the diagnosis to the root-cause table below and apply only the matching
   fix. Do not relax constraints beyond what the diagnosis requires.

## 2. Root-cause table

| Flag / symptom | Root cause | Fix |
|---|---|---|
| `sticky_blocked=True` | Matched the wrong buffer, or a normalized buffer where raw was needed | Reposition/switch the sticky buffer (§3) |
| `modifier_blocked=True` | `offset`/`depth`/`distance`/`within`/`startswith`/`endswith`/`fast_pattern` too narrow | Loosen the modifier (§4) |
| `keyword_blocked=True` | The `content`/`pcre` string does not appear as written | Split anchors or generalize the regex (§5) |
| no variant fires | Payload lives in a field the rule never inspects | Re-read `verify_suricata_keyword` for the right buffer (§3) |

## 3. Correct the sticky buffer

The general cause: the match is run against the wrong bytes.

- Place each match in the field the exploit actually lives in — `http.uri` / `http.uri.raw`, `http.request_body`, `http.request_header` for request headers, `http.response_header` for response headers, `http.cookie`, `http.method`, etc. Use ambiguous `http.header` only when both directions are intentional.
- **Raw vs normalized**: several buffers have a `.raw` counterpart that inspects exact wire bytes while the base buffer is normalized (percent-decoded, case-folded, dot-segment-collapsed). A normalized buffer can silently swallow the very bytes the attack depends on.

| Normalized buffer | Raw counterpart | Raw is required when |
|---|---|---|
| `http.uri` | `http.uri.raw` | Path-traversal `/../`, `/./`, `%2e%2e%2f` |
| `http.host` | `http.host.raw` | Case-sensitive host bytes |
| `http.header` | `http.request_header` / `http.response_header` | Direction-specific parsing with `flow` |

Path-traversal example — the engine collapses `/../` in the normalized buffer, so `/../../` matches nothing:

```suricata
# wrong: normalized buffer has already resolved dot-segments
http.uri; content:"/../../";

# right: raw bytes keep /../ intact, anchored by a stable prefix
http.uri.raw; content:"/static"; content:"/../../"; nocase;
```

- **Sticky inheritance**: a sticky buffer binds **every following** `content`/`pcre` until the next sticky. If a later match needs a different field, emit a new sticky before it. Call `verify_suricata_keyword("<buffer>")` to confirm the exact semantics of any buffer you are unsure about.

## 4. Loosen over-constrained modifiers

`offset` / `depth` / `distance` / `within` / `startswith` / `endswith` / `fast_pattern` each shrink the search window. If the payload legitimately appears outside that window, the rule misses.

- Remove or widen the specific modifier flagged by `modifier_blocked`, keeping the others.
- Prefer `nocase` and relative `distance`/`within` (with generous bounds) over absolute `offset`/`depth` when the exact position is not guaranteed.

```suricata
# too strict: body must start with the token within 8 bytes
http.request_body; content:"updatexml"; depth:8;

# relaxed: anywhere in the body, case-insensitive
http.request_body; content:"updatexml"; nocase;
```

## 5. Fix over-fitted content / pcre

If `keyword_blocked=True` (or `verify_suricata_keyword` confirms the keyword exists but it still misses), the string was over-fit to one exact request byte sequence.

- Split one long brittle string into a stable prefix + the true payload tokens.
- Prefer exact `content` bytes over long `pcre`; keep only bytes that are invariant across the real attack.
- The model decides whether `pcre` is the right representation. Do not introduce
  or keep `pcre` merely because the previous rule used it. If `pcre` is needed,
  generalize only the diagnosed over-constrained part and keep the regex bounded
  and semantically specific.

```suricata
# over-fit: one long string that any byte drift breaks
content:"/wp-admin/admin-ajax.php?action=revslider_show_image&img=../wp-config.php";

# split: stable path + the traversal token that matters
content:"/wp-admin/admin-ajax.php"; content:"../wp-config.php"; distance:0; within:60;
```

## Final step

Rebuild the rule keeping the real attack-payload logic and relax only the
diagnosed constraint. Return the revised rule set through the structured output;
the planner owns pre-validation, compilation, and Suricata validation. The goal
is the positive PoC alerting while every negative PoC stays quiet.
