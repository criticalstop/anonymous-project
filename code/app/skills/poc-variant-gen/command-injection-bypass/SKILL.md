---
name: command-injection-bypass
description: Use when a transmitted command-injection payload reaches a documented shell sink and another shell-valid representation executes the same command and arguments. Covers equivalent separators, $IFS whitespace, quoting or escaping that normalizes to the same command, command-substitution forms, shell wrappers, and Windows case or caret handling. Not for changing the executed command, adding a callback, changing the sink, or using shell syntax unsupported by the documented target.
license: Apache-2.0
metadata:
  author: sheep
  version: "1.0"
---

# Command-injection bypass

## Transformation

Select one representation change that preserves the command and arguments after
the documented shell parses the transmitted value.

Eligible families include:

- POSIX separators such as `;`, `&`, `&&`, `|`, `||`, and newline when the sink
  executes the resulting command sequence;
- command substitution through `$()` or backticks when the executed command is
  unchanged;
- shell whitespace through `$IFS` or `${IFS}` when the target shell expands it to
  equivalent argument separation;
- quote or backslash splitting of command tokens only when shell parsing yields
  the same final command and arguments;
- an explicit shell wrapper or executable path only when the same command is
  still executed;
- Windows command case or caret escaping only when the documented cmd.exe or
  PowerShell sink processes it equivalently.

Apply one coherent bypass to the complete transmitted payload. The decoded shell
command, arguments, target host, and attack purpose must remain the same.

## Preserve

Keep the vulnerable endpoint, parameter or carrier, method, request count and
order, authentication, shell sink, separator semantics, command arguments, and
all non-selected bytes unchanged.

## Do not use for

- Replacing the command with a different command or operation.
- Adding a reverse shell, callback, download, persistence, retry, or fallback.
- Moving the payload to a carrier with no evidence that it reaches the shell sink.
- Syntax unsupported by the documented POSIX shell, cmd.exe, or PowerShell.
- Double encoding or charset tricks that do not decode to the same shell command.
- Random punctuation changes that do not affect command execution.

## Candidate note

Quote the original and final transmitted payload, name the shell-parsing
equivalence, and show the resulting command and arguments are unchanged.
