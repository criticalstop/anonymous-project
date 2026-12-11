---
name: compile-error-fix
description: This guide provides instructions for fixing Suricata syntax errors when previously generated rules trigger a compilation error in Suricata test mode.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.1"
---

# Suricata Rule Fixing Guide

## When to Use This Skill
Use this skill for syntax errors, malformed rule options, or modifier-order
errors. For an unknown-keyword error, first apply the direct correction supplied
in the planner's `[UNKNOWN_KEYWORD]` feedback. Use this skill's keyword lookup
only if that structured correction is missing or ambiguous.

## Instructions

### Step 1: Format & Punctuation Check
A Suricata rule consists of two parts: the Rule Header and the Rule Options. Most syntax errors originate from missing punctuation in the options section.
1. **Outer Enclosure:** The rule options must be completely enclosed within parentheses `()`.
2. **Semicolon Termination:** Every keyword declaration within the options must end with a semicolon `;` (e.g., `classtype:bad-unknown; sid:123; rev:1;`).
3. **Double Quotes Check:** The values for `content`, `pcre`, and `msg` must be strictly enclosed in double quotes `""`.
4. **Special Character Escaping:** Check if the payload string contains an
   unescaped semicolon `;` or double quote `"`. Semicolons must be represented
   with hex notation (for example `|3B|`), and quotes must not break the outer
   `content:"..."` value. Backslashes inside `pcre` must be escaped correctly.
   A colon inside a quoted `content` value does not require hex conversion.

### Step 2: Keyword Validation
Language models sometimes hallucinate non-existent keywords. In this case suricata will output `Error: detect-parse: unknown rule keyword '<non-existent keyword>'`.
If the structured feedback does not already give a definitive replacement and
the keyword remains ambiguous:
1. Call `verify_suricata_keyword` once for the suspicious keyword.
2. **Process the Tool's Response:**
   - If the tool returns **usage documentation**, read it carefully and rewrite the rule strictly following the syntax provided in the doc.
   - If the tool indicates the **keyword does not exist** and provides suggestions (e.g., suggesting `http.uri` instead of `http.url`), you MUST immediately replace the incorrect keyword with the correct one from the suggestions.

### Step 3: Positional Relationship & Order Check
Suricata imposes strict requirements on the order of modifiers. For example, suricata will output `detect-nocase: nocase needs preceding content option` when `nocase` keyword has no preceding `content` keyword. 
Check if the options sequence strictly follows this formula:
1. **Prefix Modifiers (Sticky Buffers):** Must be declared **BEFORE** the content they constrain, and can only be declared ONCE per logical block (e.g., `http.method; content:"GET";`). Common prefix modifiers include: `http.uri`, `http.request_body`, `http.request_header`, `http.response_header`, etc. Use the directional header buffer matching `flow`.
2. **Core Match:** `content:"...";` or `pcre:"/.../";`
