# Optional Owner-Applied Ruleset Template (`#10`)

> **Not applied automatically.** Live `main` branch protection / rulesets are intentionally left untouched for repository owners to enable when desired.

## Check Name Mapping

- **Workflow:** `Brand Assets Contract` (`.github/workflows/brand-assets.yml`)
- **UI display label:** `Brand Assets Contract / verify-brand-assets`
- **Ruleset API `context`:** `verify-brand-assets` (`integration_id: 15368` — GitHub Actions)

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
