---
name: sensitive-file-discovery
description: Use only for a CVE whose exploit primitive is direct retrieval of a known sensitive configuration file such as an environment file. Generate a bounded set of deployment-specific file names that preserve the same file family while remaining distinct from normal static assets. Not for arbitrary path suffix fuzzing, unrelated secrets, or turning the rule into a generic wildcard match.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# Sensitive file discovery

## Transformation

Replace the baseline sensitive-file name with one bounded deployment-specific
variant from the same configuration-file family. Variants must be justified by
common deployment naming or the vulnerability evidence, for example an
environment file with a documented environment, backup, or sample suffix.

Generate one concrete file path per candidate run. Do not generate a broad
family in a single source file.

## Preserve

Keep the method, request count and order, host, parent directory, sensitive-file
family, and absence of authentication unchanged.

## Do not use for

- Adding arbitrary suffixes, extensions, or directory traversal.
- Mixing configuration-file retrieval with another vulnerability.
- Treating normal assets or health checks as sensitive-file candidates.
- A rule that would match every path starting with the file-family prefix.

## Candidate note

State the original and variant file path, why the variant belongs to the same
known sensitive-file family, and the nearest non-sensitive path that must stay
outside the generated rule.
