# supernova-audit

Is this git repository safe to publish? `audit-publication.sh` scans a repo for
credentials, Terraform state (including state packed inside `.tfplan` zip
archives), third-party email addresses and a missing `LICENSE`, in the working
tree or across the whole history.

```bash
audit-publication.sh <repo-path> [--mode=fast|full] [--format=text|json] [--fail-on=critical|high|medium]
```

| Mode | Scans | Used by |
|---|---|---|
| `fast` | tracked files, plus staged changes | pre-commit |
| `full` (default) | `fast`, plus every commit on every ref, with zip archives unpacked | CI, before publishing |

Exit `0` clean, `1` findings at or above `--fail-on` (default `medium`), `2`
invocation error. Needs bash 4+, git, [gitleaks](https://github.com/gitleaks/gitleaks) 8.x and unzip.

## Rules

| Rule | Severity |
|---|---|
| `credential`, `archive-credential`, `terraform-state` | critical |
| `third-party-email` | high |
| `archive-unscanned`, `license-missing` | medium |
| `private-address` | info |

Suppressions live in `audit-publication.allow`: one per line, with a required
justification. The `at` kind pins an entry to one `<commit>:<path>`, for history
that cannot be rewritten (closed PR refs); never use `path` for that. Point `AUDIT_ALLOWLIST` at another file to override it.

## As a pre-commit hook

```yaml
- repo: https://github.com/Piwero/supernova-audit
  rev: v1.0.0
  hooks:
    - id: audit-publication
```

The hook runs `--mode=fast --fail-on=high`. A repo preparing for publication
sets `args: [--mode=fast]` so a missing `LICENSE` blocks as well.

## Tests

```bash
bash tests/audit-publication.test.sh
```

Every fixture is built at run time with random credential-shaped strings; no
real or fixed token is stored here.
