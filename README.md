# Building a Secure CI/CD Pipeline

Public assignment repository for the Secure Software Development individual project. The final source tree uses `process.env.AWS_KEY`, safe JavaScript, a restricted Terraform security group, and lodash `4.18.1`.

## Pipeline

`.github/workflows/security.yml` runs for pull requests targeting `main`, pushes to `main` and `assignment/**`, and manual dispatches. It includes:

- Gitleaks source-tree scanning.
- Semgrep `p/security-audit` plus a focused unsafe-eval regression rule.
- Trivy hard and soft gates; the soft gate uploads SARIF.
- Checkov IaC scanning.
- A Node.js build and a ZAP baseline scan gated by `needs: build`.

The Trivy action release is referenced as `aquasecurity/trivy-action@v0.36.0` because that is the published Git tag; the unprefixed `0.36.0` reference does not resolve.

Gitleaks scans the checked-out source tree rather than old Git history. This allows the assignment's fake-only key to remain in the preserved vulnerable-PR history as evidence while the remediation commit passes against the current tree. This is not a production substitute for history scanning: a real exposed credential must be revoked/rotated and historical copies handled according to incident-response policy.

## Assignment deliverables

See [`SUBMISSION.md`](SUBMISSION.md) for the complete workflow, security policy, DAST snippet, 100–150 word `ignore-unfixed` explanation, reflection, and evidence index. Genuine GitHub UI screenshots are stored in [`evidence/`](evidence/).

No real credentials are used. The only hardcoded key was a nonfunctional demonstration string committed on the vulnerable stage and removed in the remediation stage.
