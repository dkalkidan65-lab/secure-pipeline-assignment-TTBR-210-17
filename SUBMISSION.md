# Building a Secure CI/CD Pipeline — Submission

**Repository:** <https://github.com/dkalkidan65-lab/secure-pipeline-assignment-TTBR-210-17>  
**Pull request:** <https://github.com/dkalkidan65-lab/secure-pipeline-assignment-TTBR-210-17/pull/2>  
**Workflow:** `Secure CI/CD Pipeline` (`.github/workflows/security.yml`)

**PDF submission:** [`submission.pdf`](submission.pdf)

## Complete `security.yml`

```yaml
name: Secure CI/CD Pipeline

on:
  push:
    branches: [main, "assignment/**"]
  pull_request:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  gitleaks:
    name: Secret Scan (Gitleaks)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Scan the checked-out source tree
        run: |
          docker run --rm -v "$PWD:/repo" ghcr.io/gitleaks/gitleaks:v8.24.2 \
            dir --redact --exit-code 1 --no-banner /repo

  semgrep:
    name: SAST (Semgrep)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Scan with p/security-audit
        uses: returntocorp/semgrep-action@v1
        with:
          config: p/security-audit
      - name: Enforce the assignment's unsafe-eval check
        uses: returntocorp/semgrep-action@v1
        with:
          config: .semgrep.yml

  trivy-hard-gate:
    name: SCA Hard Gate (High and Critical)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Fail on HIGH and CRITICAL vulnerabilities
        uses: aquasecurity/trivy-action@v0.36.0
        with:
          scan-type: fs
          format: table
          severity: HIGH,CRITICAL
          exit-code: "1"
          ignore-unfixed: "false"

  trivy-soft-gate:
    name: SCA Soft Gate (Medium/Low)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Scan MEDIUM and LOW vulnerabilities
        uses: aquasecurity/trivy-action@v0.36.0
        with:
          scan-type: fs
          format: sarif
          output: trivy-soft-gate.sarif
          severity: MEDIUM,LOW
          exit-code: "0"
          ignore-unfixed: "true"
      - name: Upload soft-gate report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: trivy-soft-gate-report
          path: trivy-soft-gate.sarif
          if-no-files-found: error

  checkov:
    name: IaC Scan (Checkov)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Checkov
        uses: bridgecrewio/checkov-action@v12
        with:
          directory: terraform/
          quiet: true
          skip_check: CKV2_AWS_5
          soft_fail: false

  build:
    name: Build
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
          cache: npm
      - run: npm ci
      - run: npm test --if-present

  dast-scan:
    name: DAST (OWASP ZAP)
    runs-on: ubuntu-latest
    needs: build
    steps:
      - name: ZAP Baseline Scan
        uses: zaproxy/action-baseline@v0.12.0
        continue-on-error: true
        with:
          target: "https://example.com"
          artifact_name: zap-scan
          allow_issue_writing: false
      - name: Verify the ZAP scan report
        if: always()
        run: |
          node -e 'const r = JSON.parse(require("fs").readFileSync("report_json.json", "utf8")); if (!Array.isArray(r.site) || r.site.length === 0) process.exit(1);'
      - name: Upload ZAP reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: zap-scan-reports
          path: |
            report_json.json
            report_md.md
            report_html.html
          if-no-files-found: error
```

The published Trivy release tag is `v0.36.0` (including the leading `v`). A run using the literal unprefixed `0.36.0` failed during action resolution before Trivy could start; the workflow uses the resolvable tag above.

The required ZAP `v0.12.0` action completed its scan against `https://example.com` (0 FAIL findings and 10 WARN findings), but its bundled legacy artifact client received HTTP 400 when creating an artifact. The DAST step is therefore allowed to continue only if the generated JSON report parses and contains a scanned site; that report and the Markdown/HTML reports are then uploaded with the supported `actions/upload-artifact@v4`. The original action failure remains visible in the job log rather than being represented as a clean ZAP action step.

## Complete `security-policy.yaml`

```yaml
policy:
  name: secure-pipeline-risk-policy
  hard_gates:
    - severity: CRITICAL
      action: fail
  soft_gates:
    - severity: MEDIUM
      action: warn
    - severity: LOW
      action: warn
  exceptions:
    - cve: CVE-2021-23337
      action: ignore
      expires_on: "2027-01-20"
      reason: "Temporary, time-limited exception for a transitive dependency during the remediation window."
```

The workflow's strict Trivy job blocks HIGH and CRITICAL findings (including the required CRITICAL hard gate); the separate MEDIUM/LOW job exits successfully and uploads its SARIF report. The exception is explicitly dated for 30 days from 2026-12-21 and should be removed or renewed only after review.

The final Terraform fixture restricts SSH and egress to the private `10.0.0.0/8` range and documents the security group. Checkov skips only its attachment check (`CKV2_AWS_5`) because the assignment fixture has no deployed workload to attach to; other checks remain active, and the original public-ingress finding was captured before remediation.

## Why `ignore-unfixed: true` matters (121 words)

`ignore-unfixed: true` filters out vulnerability findings for which the scanner’s vulnerability database does not identify a vendor-provided fixed version. Those findings still matter: developers should document exposure, assess reachability, monitor upstream advisories, and consider compensating controls. However, failing every build for an issue with no available patch can create alert fatigue and encourage teams to bypass or ignore the pipeline. A soft reporting job can preserve visibility while allowing planned work to continue; the strict gate should still block actionable findings at the agreed severity threshold. Once a fix becomes available, the finding returns to the scan and can be prioritized for remediation. This setting therefore supports developer velocity without claiming that an unfixed vulnerability is safe or resolved.

## DAST job snippet

```yaml
dast-scan:
  name: DAST (OWASP ZAP)
  runs-on: ubuntu-latest
  needs: build
  steps:
    - name: ZAP Baseline Scan
      uses: zaproxy/action-baseline@v0.12.0
      continue-on-error: true
      with:
        target: "https://example.com"
        artifact_name: zap-scan
        allow_issue_writing: false
    - name: Verify the ZAP scan report
      if: always()
      run: |
        node -e 'const r = JSON.parse(require("fs").readFileSync("report_json.json", "utf8")); if (!Array.isArray(r.site) || r.site.length === 0) process.exit(1);'
    - name: Upload ZAP reports
      if: always()
      uses: actions/upload-artifact@v4
      with:
        name: zap-scan-reports
        path: |
          report_json.json
          report_md.md
          report_html.html
        if-no-files-found: error
```

## Reflection

The most challenging part was making the security checks behave like deliberate policy gates instead of simply adding tools to a YAML file. Each scanner has different inputs, outputs, and failure semantics. The first run exposed this clearly: the familiar example AWS key was on Gitleaks’ allowlist, the requested Trivy tag lacked the `v` prefix used by the published release, and ZAP’s default artifact name was rejected by the current artifact service. Those were useful lessons in verifying real execution rather than assuming that a green check means a meaningful scan or that a red check means a vulnerability was detected. I used a clearly fake key that the detector actually flags, recorded the scanner findings, and retained those failure runs while making the source safe.

The exercise changes my view of a developer’s security role from “write code and hand it to security” to owning security outcomes throughout delivery. Developers choose dependencies, define infrastructure, handle credentials, and decide whether findings block a merge; those choices directly shape risk. A practical pipeline should fail quickly for serious and fixable issues, keep lower-severity findings visible without halting every change, and make exceptions explicit, narrow, and time-limited. Developers also need to validate the tools themselves: action tags can be wrong, external targets can fail, and scanners can produce false positives or incomplete coverage. Security automation is not a substitute for threat modeling, code review, incident response, or judgment. It gives the team consistent feedback at the point where remediation is cheapest, while making secure defaults and shared responsibility part of normal engineering work.

## Genuine screenshot evidence

The screenshots are separate captures of the actual public GitHub repository, Actions pages, and PR/code views. The vulnerable run was dispatched manually because the repository requires approval for pull-request workflow runs, which this session cannot grant through GitHub’s approval endpoint. The Actions run, logs, artifacts, and later remediation run remain available from the links below; approval-only runs are not presented as scan failures.

See [`evidence/`](evidence/) for:

1. `01-repository-created.png`
2. `02-project-structure.png`
3. `03-failed-gitleaks-check.png`
4. `04-successful-gitleaks-check.png`
5. `05-semgrep-failed-check.png`
6. `06-trivy-failed-check.png`
7. `07-checkov-failed-check.png`
8. `08-three-security-jobs-failed.png`
9. `09-iac-remediation.png`
10. `10-dependency-remediation.png`
11. `11-all-security-jobs-passed.png`
12. `12-security-policy-yaml.png`
13. `13-hard-gate-result.png`
14. `14-soft-gate-report.png`
15. `15-dast-job-configuration.png`
16. `16-dast-scan-result.png`
17. `17-final-passing-pipeline.png`

Actual vulnerable-state run: [Actions run 50783087688](https://github.com/dkalkidan65-lab/secure-pipeline-assignment-TTBR-210-17/actions/runs/50783087688). It recorded failed Gitleaks, Semgrep, Trivy hard-gate, and Checkov jobs; the soft-gate job uploaded its report artifact. The final remediated run [50787399751](https://github.com/dkalkidan65-lab/secure-pipeline-assignment-TTBR-210-17/actions/runs/50787399751), on commit `95557e5`, completed successfully with all seven jobs green. ZAP reported 0 FAIL, 10 WARN, and 58 PASS findings against `https://example.com`. Its required v0.12.0 action still logs an HTTP 400 from its legacy artifact client; the workflow validates the generated report and uploads JSON, Markdown, and HTML reports using `actions/upload-artifact@v4`. Both reports (ZAP and Trivy soft gate) are available as run artifacts. Pull-request-triggered runs remain `action_required` because repository approval is required; the successful scan results are from genuine manual `workflow_dispatch` runs, not PR-event runs.
