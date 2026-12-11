---
name: xss-case
description: Use when the positive PoC sends an HTML tag, event-handler name, or JavaScript scheme whose letter case is insensitive to the browser parser. Not when the payload contains no case-insensitive markup token.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# `xss-case`

## Transformation

Toggle the letter case of one or more HTML tag names, event-handler names, or
the `javascript:` scheme in the transmitted attack value.

## Preserve

Keep delimiters, attribute names, script content, endpoint, parameter names,
request count, and execution flow unchanged.

## Example

```text
<img src=x onerror=alert(1)>
<ImG src=x OnErRoR=alert(1)>
```

## Candidate note

Name the transmitted markup token whose case changed.
