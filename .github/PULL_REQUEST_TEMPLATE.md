## Summary

Describe the change concisely, the business/user value it delivers, and what stays out of scope.

## Linked Issues

<!-- Use `Closes #<N>` ONLY for issues completely resolved by this PR.
     NEVER place closing verbs (`Fixes`, `Closes`, `Resolves`) next to unrelated or non-closing issue numbers (even negated). Use `Related to #<N>` instead. -->
- Closes #
- Related to #

## Anti-Contract-Theater & Real E2E Verification

- [ ] Real end-to-end user journey or runtime execution test added/updated (no stubbed `ok: True` handlers or mock-only contract theater)
- [ ] Negative/failure-path behavior verified (malformed, tampered, or out-of-contract inputs fail closed deterministically)
- [ ] Existing tests were NOT weakened, skipped, or deleted to make CI pass

## Real E2E Receipt & Verification Commands

Paste exact local/CI commands executed and their observed pass/fail receipts:

```text
# e.g. python3 -m unittest discover -v
```

## Caliber v2.1 UI/UX & Brand Compliance

<!-- Check all applicable items or note `N/A` for non-UI/non-brand changes. -->
- [ ] Obsidian-First `#0F172A` / Calm Canvas `#FFFFFF`, strict 6-token brand partition, 0% 33-hex legacy blocklist, and WCAG 2.2 SC 1.4.11 `#64748B` contrast verified
- [ ] Zero-CLS explicit `width`/`height` dimensions enforced (paired `#gh-light-mode-only`/`#gh-dark-mode-only` anchors and zero `<picture>` in GitHub READMEs)
- [ ] Product names use exact Space-Separated Title Case (`SHAFT Engine`, `Chaos Engine`, `Chaos Control`, `Chaos Terminal`, `Chaos Cut`, `Chaos VR`, `Chaos Hub`)

## Riskiest Assumption

State the single riskiest assumption in this PR and how it was tested or mitigated.

## Merge Strategy, Security & Governance

- [ ] `--merge` compatibility verified (clean merge-commit history; no `--squash`, `--rebase`, or `--auto` assumptions; merge-queue safe where enabled)
- [ ] Zero accidental closing verbs near unrelated or non-closing issue numbers (verified via `closingIssuesReferences` where applicable)
- [ ] No secrets, tokens, credentials, PII, client/employer material, or local private paths included
- [ ] Any GitHub Actions `uses:` references added/modified are pinned to full 40-character commit SHAs on a supported Node.js runtime
- [ ] Independent fresh-context adversarial review completed before merge
