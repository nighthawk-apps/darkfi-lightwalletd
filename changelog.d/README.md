# Changelog Fragments (`changelog.d`)

Feature and fix branches add a short Markdown fragment here instead of editing
[`CHANGELOG.md`](../CHANGELOG.md) directly. This avoids merge conflicts and keeps
release notes accurate.

## Naming

Create a file named `<slug>.<category>.md`:

- `slug`: lowercase ASCII letters, digits, and `-` (for example `stream-rpc-budget` or `pr-42-fix`).
- `category`: one of:
  - `security` — security fixes and hardening
  - `added` — new features or configuration options
  - `changed` — changes in existing functionality
  - `deprecated` — soon-to-be removed features
  - `removed` — removed features
  - `fixed` — bug fixes
  - `dependencies` — notable dependency or MSRV updates

## Format

Write one or more Markdown bullet points starting with `- `. Do not include
Markdown headings (`#`, `##`, `###`). Example:

```markdown
- Enforce global `max_concurrent_stream_rpcs` budget (default `400`) across streaming RPCs.
```

Validate locally before pushing:

```bash
python3 scripts/check-changelog.py
```

## Releasing

At release time, run:

```bash
python3 scripts/combine-changelog.py <version>
```

This combines all fragments into [`CHANGELOG.md`](../CHANGELOG.md) and removes the
consumed fragment files.
