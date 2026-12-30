# SecureFix AI: Multi-Language Architecture

Language detection is deterministic. It uses file extensions, manifests, and excluded generated folders such as `node_modules` and `vendor`.

## Registry

The adapter target list is Python, JavaScript, TypeScript, Java, PHP, C, C++, C#, Go, and Ruby.

A language is supported only when its tools are detected and its adapter tests pass. Detection alone is not support.

Python starts from the current compile, Ruff, pytest, and `ast` checks. Those checks still run only for the approved GitHub repository.

## Missing tools and unsupported cases

If a required tool is missing, the result is not a pass. New check statuses include `NOT_CONFIGURED`, `NOT_APPLICABLE`, `PENDING`, `RUNNING`, and `NEEDS_HUMAN_REVIEW`. Existing `PASSED`, `FAILED`, `SKIPPED`, and `ERROR` records stay readable.

`compute_overall` still passes only when every required check passed, except the existing Ruff skip when no Python file changed.

## Execution

The isolation review has not approved non-Python execution. Other languages stay unsupported for remediation even if a compiler is installed.
