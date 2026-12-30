# Optional Owner-Applied Ruleset Template (`#10`, `#39`, `#40`)

> **Not applied automatically.** Live `main` branch protection / rulesets are intentionally left untouched for repository owners to enable when desired.

## Enforced Policy Contract

- **Branch protection:** `deletion` and `non_fast_forward` enabled on `refs/heads/main`.
- **Signed commits:** `required_signatures` enabled so every commit on `main` carries a verified cryptographic signature.
- **Merge-only policy:** `pull_request.parameters.allowed_merge_methods: ["merge"]` enforces `--merge` commits only (no squash, no rebase) and requires review thread resolution.
- **Required status checks (`integration_id: 15368` — GitHub Actions):**
  - `verify-brand-assets` (`.github/workflows/brand-assets.yml`)
  - `Supply-Chain, Ruleset & Catalog Audit` (`.github/workflows/security.yml`)

## Apply (Owner Action)

```bash
gh api --method POST repos/AutomatestHQ/.github/rulesets \
  --input .github/rulesets/main-brand-assets.json
```

Verify after applying:

```bash
gh api repos/AutomatestHQ/.github/rulesets
```

Optional: set `"strict_required_status_checks_policy": true` in a copy if you want PR branches required to be up to date with `main` before merging.

## Remove / Disable

```bash
gh api --method DELETE repos/AutomatestHQ/.github/rulesets/<ruleset-id>
```
