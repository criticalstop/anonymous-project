---
name: rule-pcre-keyword
description: Provides guidelines for effectively using the pcre (Regular Expressions) keyword in Suricata rules, including syntax, performance optimization, and modifiers.
---

# Suricata PCRE Keyword Guide

## When to Use This Skill

Use this skill when you need to:

- Match complex string patterns in network payloads that basic `content`, `within`, `distance` keywords cannot handle.
- Utilize specific regular expression modifiers for advanced threat detection.
- Write high-performance Suricata rules by correctly combining resource-heavy regular expressions with fast pattern matching.

## Instructions

1. **Use the Correct Syntax Format**
   Ensure your `pcre` keyword follows the standard format: `pcre:"/<regex>/opts";`. 
   *Example:* To match exactly six consecutive digits, use `pcre:"/[0-9]{6}/";`.

2. **Choose Whether PCRE Is Appropriate**
   The model decides whether `pcre` is needed. Prefer literal `content` plus
   modifiers when they express the condition clearly. When `pcre` is chosen,
   pair it with a literal `content` anchor when a stable anchor exists, because
   Suricata can prefilter candidates before evaluating the regex. Do not
   fabricate an anchor merely to satisfy this preference; a standalone `pcre`
   is acceptable when the required syntax or boundary cannot be expressed
   safely with `content` and modifiers.
   *Example:* `content:"NICK "; pcre:"/NICK .*USA.*[0-9]{3,}/i";`

3. **Apply the Right Modifiers (opts)**
   Append standard Perl-compatible modifiers directly after the closing slash of your regex to change its behavior:
   * **`i`**: Makes the regex case-insensitive (by default, PCRE is case-sensitive).
   * **`s`**: Allows the dot (`.`) to match newline characters (by default, the payload is inspected as one line and `.` does not match newlines).
   * **`m`**: Treats a single-line payload as multiple lines.
   * **`A`**: Anchors the pattern to the beginning of the buffer (similar to `^` in regex).
   * **`E`**: Ignores newline characters at the end of the payload buffer.
   * **`G`**: Inverts the greediness of the regex.
   No other Right Modifiers are allowed.

4. **Escape Required Characters**
   When writing your regex inside the `pcre` keyword, you must explicitly escape the following characters to avoid breaking the Suricata rule parser:
   * Semicolon: `;`
   * Backslash: `\`
   * Double quote: `"`
