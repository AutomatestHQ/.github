# Security Policy

This is the default organization-wide security disclosure policy for **[AutomatestHQ](https://github.com/AutomatestHQ)** repositories. Individual repositories may provide a repository-specific `SECURITY.md` with additional product scope; where absent, this policy applies.

## Supported Versions

Unless a repository specifies a dedicated LTS branch, security fixes are applied to the **latest published release** (and active default branch `main`). Please upgrade to the latest version before reporting a vulnerability.

## Reporting a Vulnerability

**Do not open a public GitHub issue, pull request, or discussion for a security vulnerability.** Public disclosure before a fix is available puts users at risk.

1. **Preferred — GitHub Private Vulnerability Reporting:**
   Open a private advisory directly on the affected repository via **Security -> Advisories -> Report a vulnerability** (for example: `https://github.com/AutomatestHQ/<repo>/security/advisories/new`).
2. **Fallback — Direct Maintainer Email:**
   If private vulnerability reporting is unavailable for a repository, email **[info@automatest.org](mailto:info@automatest.org)** (CC **[mohabmohie@gmail.com](mailto:mohabmohie@gmail.com)**) with `[SECURITY]` in the subject line.

Please include:
- The affected repository, component, and version or commit SHA.
- A clear description of the vulnerability and potential impact.
- Minimal reproduction steps, proof of concept, or configuration.
- Suggested mitigations or patches (optional, appreciated).

## Response Timeline

| Stage | Target |
| :--- | :--- |
| Acknowledgement | Within **48 hours** of receipt |
| Initial triage & assessment | Within **5 business days** |
| Fix & coordinated release | Prioritized by severity (critical/high expedited) |

## Scope

**In scope:**
- Production source code, published packages, CLI tools, container images, and installer/bootstrapper scripts under `AutomatestHQ`.
- CI/CD workflow supply-chain vulnerabilities (unpinned actions, credential leakage, script injection).
- Unsafe default configurations or dependency vulnerabilities with a reachable exploit path.

**Out of scope:**
- Example/fixture test code with no production impact.
- Third-party upstream vulnerabilities without an exploitable path in `AutomatestHQ` repositories.
- Social engineering, phishing, or denial-of-service against third-party infrastructure.

## Coordinated Disclosure

We follow coordinated vulnerability disclosure:
1. Private report received and acknowledged.
2. Maintainers verify, reproduce, and assess severity.
3. A fix and regression test are developed privately.
4. The patched release ships and a GitHub Security Advisory is published, crediting the reporter unless anonymity is requested.
