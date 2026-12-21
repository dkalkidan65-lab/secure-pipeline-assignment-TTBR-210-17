# Building a Secure CI/CD Pipeline

Public assignment repository for the Secure Software Development individual project. The final source tree uses `process.env.AWS_KEY`, safe JavaScript, a restricted Terraform security group, and lodash `4.18.1`.

## Pipeline

`.github/workflows/security.yml` runs for pull requests targeting `main`, pushes to `main` and `assignment/**`, and manual dispatches. It includes:

- Gitleaks source-tree scanning.
- Semgrep `p/security-audit` plus a focused unsafe-eval regression rule.
- Trivy hard and soft gates; HIGH/CRITICAL block except the exact, expiring lodash CVE exception, while MEDIUM/LOW findings are reported as non-blocking warnings in SARIF.
- Checkov IaC scanning.
- A Node.js build and a ZAP baseline scan gated by `needs: build`; a strict scan and report validator fail on scan errors, High/Critical alerts, or invalid reports.

The hard-gate policy and exact exception expiry are enforced by `scripts/enforce_trivy_policy.rb`. Tests cover the exception match, package/CVE/severity scope, and automatic expiry rejection. ZAP informational/low/medium findings are warnings; High/Critical findings and scanner/report failures block the job. See [`SUBMISSION.md`](SUBMISSION.md) for the full gate distinction and ZAP artifact-uploader workaround.

The Trivy action release is referenced as `aquasecurity/trivy-action@v0.36.0` because that is the published Git tag; the unprefixed `0.36.0` reference does not resolve.

Gitleaks scans the checked-out source tree rather than old Git history. This allows the assignment's fake-only key to remain in the preserved vulnerable-PR history as evidence while the remediation commit passes against the current tree. This is not a production substitute for history scanning: a real exposed credential must be revoked/rotated and historical copies handled according to incident-response policy.

## Assignment deliverables

See [`SUBMISSION.md`](SUBMISSION.md) for the complete workflow, security policy, DAST snippet, 100–150 word `ignore-unfixed` explanation, reflection, and evidence index. Genuine GitHub UI screenshots are stored in [`evidence/`](evidence/).

No real credentials are used. The only hardcoded key was a nonfunctional demonstration string committed on the vulnerable stage and removed in the remediation stage.
