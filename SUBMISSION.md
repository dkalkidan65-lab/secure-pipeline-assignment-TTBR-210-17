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
          format: json
          output: trivy-hard-gate.json
          severity: HIGH,CRITICAL
          exit-code: "0"
          ignore-unfixed: "false"
      - name: Enforce hard gates and CVE exception expiry
        run: ruby scripts/enforce_trivy_policy.rb security-policy.yaml trivy-hard-gate.json
      - name: Upload hard-gate report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: trivy-hard-gate-report
          path: trivy-hard-gate.json
          if-no-files-found: warn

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
      - run: ruby test/security_policy_test.rb
      - run: npm ci
      - run: npm test --if-present

  dast-scan:
    name: DAST (OWASP ZAP)
    runs-on: ubuntu-latest
    needs: build
    steps:
      - uses: actions/checkout@v4
      - name: ZAP Baseline Scan
        uses: zaproxy/action-baseline@v0.12.0
        id: zap-action
        continue-on-error: true
        with:
          target: "https://example.com"
          artifact_name: zap-scan
          allow_issue_writing: false
      - name: Run strict ZAP baseline scan
        run: |
          mkdir -p zap-work
          chmod a+w zap-work
          touch zap-work/zap-verified.json zap-work/zap-verified.md zap-work/zap-verified.html
          chmod a+w zap-work/zap-verified.json zap-work/zap-verified.md zap-work/zap-verified.html
          docker run --rm --network=host -v "$PWD/zap-work:/zap/wrk/:rw" \
            ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
            -t https://example.com -I \
            -J zap-verified.json -w zap-verified.md -r zap-verified.html
      - name: Validate ZAP results and enforce DAST threshold
        run: ruby scripts/validate_zap_report.rb zap-work/zap-verified.json example.com
      - name: Upload ZAP reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: zap-scan-reports
          path: |
            report_json.json
            report_md.md
            report_html.html
            zap-work/zap-verified.json
            zap-work/zap-verified.md
            zap-work/zap-verified.html
          if-no-files-found: error
```

The published Trivy release tag is `v0.36.0` (including the leading `v`). A run using the literal unprefixed `0.36.0` failed during action resolution before Trivy could start; the workflow uses the resolvable tag above.

The required ZAP `v0.12.0` action has a legacy artifact uploader that gets HTTP 400 on this runner. `continue-on-error` is limited to that action step so the workflow can continue; it is not the DAST gate. An independent `zap-baseline.py` execution runs without error suppression, writes a fresh JSON/Markdown/HTML report, and therefore fails the job for scanner/runtime errors or ZAP fail-level alerts. `scripts/validate_zap_report.rb` then rejects a missing, malformed, wrong-target, or incomplete report, and fails on High/Critical risk codes. Informational, Low, and Medium alerts are reported as GitHub warning annotations and do not block; High/Critical findings fail the pipeline. Reports from both action invocations are retained as an artifact.

## Complete `security-policy.yaml`

```yaml
policy:
  name: secure-pipeline-risk-policy
  hard_gates:
    - severity: CRITICAL
      action: fail
    - severity: HIGH
      action: fail
  soft_gates:
    - severity: MEDIUM
      action: warn
    - severity: LOW
      action: warn
  exceptions:
    - cve: CVE-2021-23337
      package: lodash
      severity: HIGH
      action: ignore
      expires_on: "2027-01-20"
      reason: "Temporary exception for lodash command injection in template compilation; remove or renew after review."
```

`CVE-2021-23337` is the high-severity lodash command-injection vulnerability in template compilation (affected lodash versions include 4.17.15; the fixed release is 4.17.21); the vulnerable-stage Trivy run recorded this CVE for lodash 4.17.15. Only a `HIGH` finding with both this exact CVE ID and package name `lodash` is exempt. `scripts/enforce_trivy_policy.rb` loads this policy and Trivy JSON on every hard-gate run, validates the exception expiry before evaluating findings, and fails closed if the date has passed. When the exact exception is applied, the evaluator writes a GitHub warning identifying the CVE, package, and severity. The exception remains valid through 20 January 2027 UTC; on 21 January it makes the job fail even when the current scan no longer finds the CVE. A CVE with a different package, any other CVE in lodash, or this CVE at Critical severity still fails. Unit tests cover the allowed exact match, mismatches, severity, and expiry boundary.

The hard gate blocks HIGH and CRITICAL findings (apart from the single active exception). The soft gate independently scans MEDIUM and LOW findings, exits successfully by design, and uploads SARIF so these warning-level issues remain visible without blocking delivery. It is not a substitute for the hard gate, and the exception does not apply to the soft-gate report.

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
    - uses: actions/checkout@v4
    - name: ZAP Baseline Scan
      uses: zaproxy/action-baseline@v0.12.0
      id: zap-action
      continue-on-error: true
      with:
        target: "https://example.com"
        artifact_name: zap-scan
        allow_issue_writing: false
    - name: Run strict ZAP baseline scan
      run: |
        mkdir -p zap-work
        chmod a+w zap-work
        touch zap-work/zap-verified.json zap-work/zap-verified.md zap-work/zap-verified.html
        chmod a+w zap-work/zap-verified.json zap-work/zap-verified.md zap-work/zap-verified.html
        docker run --rm --network=host -v "$PWD/zap-work:/zap/wrk/:rw" \
          ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
          -t https://example.com -I \
          -J zap-verified.json -w zap-verified.md -r zap-verified.html
    - name: Validate ZAP results and enforce DAST threshold
      run: ruby scripts/validate_zap_report.rb zap-work/zap-verified.json example.com
    - name: Upload ZAP reports
      if: always()
      uses: actions/upload-artifact@v4
      with:
        name: zap-scan-reports
        path: |
          report_json.json
          report_md.md
          report_html.html
          zap-work/zap-verified.json
          zap-work/zap-verified.md
          zap-work/zap-verified.html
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

Actual vulnerable-state run: [Actions run 50783087688](https://github.com/dkalkidan65-lab/secure-pipeline-assignment-TTBR-210-17/actions/runs/50783087688). It recorded failed Gitleaks, Semgrep, Trivy hard-gate, and Checkov jobs, including CVE-2021-23337 on lodash 4.17.15; the soft-gate job uploaded its report artifact. An intermediate strict-DAST run [50805213866](https://github.com/dkalkidan65-lab/secure-pipeline-assignment-TTBR-210-17/actions/runs/50805213866) correctly failed because the DAST job had not checked out the report-verifier script; this was fixed by adding checkout. The final run on commit `a571917` is [50806278948](https://github.com/dkalkidan65-lab/secure-pipeline-assignment-TTBR-210-17/actions/runs/50806278948); all seven jobs passed, including the policy tests, expiry evaluator, strict ZAP scan, and report validator. ZAP reported 0 FAIL, 10 WARN, and 58 PASS findings against `https://example.com`; the separate report verifier accepted the generated report and classified its informational/low/medium alerts as warnings. The required action still logs an HTTP 400 from its legacy artifact client, but the strict scan runs without error suppression and uploads the verified JSON, Markdown, and HTML reports using `actions/upload-artifact@v4`. Trivy hard-gate, soft-gate, and ZAP artifacts are available on the run. Pull-request-triggered runs remain `action_required` because repository approval is required; the successful scan results are from genuine manual `workflow_dispatch` runs, not PR-event runs.
