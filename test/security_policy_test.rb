require "date"
require "minitest/autorun"
require "yaml"
require_relative "../scripts/enforce_trivy_policy"
require_relative "../scripts/validate_zap_report"

class SecurityPolicyTest < Minitest::Test
  def setup
    @policy = YAML.safe_load_file("security-policy.yaml", permitted_classes: [Date])
    @exception = @policy.dig("policy", "exceptions", 0)
    @finding = {
      "VulnerabilityID" => "CVE-2021-23337",
      "PkgName" => "lodash",
      "InstalledVersion" => "4.17.15",
      "Severity" => "HIGH"
    }
    @report = { "Results" => [{ "Vulnerabilities" => [@finding] }] }
  end

  def test_exact_unexpired_cve_package_and_severity_is_excepted
    assert_output(/Approved exception applied: CVE-2021-23337 \(lodash, HIGH\)/) do
      TrivyPolicy.enforce(@policy, @report, today: Date.new(2027, 1, 20))
    end
  end

  def test_expired_exception_is_rejected_even_without_findings
    error = assert_raises(TrivyPolicy::PolicyError) do
      TrivyPolicy.enforce(@policy, { "Results" => [] }, today: Date.new(2027, 1, 21))
    end
    assert_match(/expired on 2027-01-20/, error.message)
  end

  def test_exception_does_not_cover_another_package_or_cve
    other_package = @finding.merge("PkgName" => "other-package")
    error = assert_raises(TrivyPolicy::PolicyError) do
      TrivyPolicy.enforce(@policy, { "Results" => [{ "Vulnerabilities" => [other_package] }] }, today: Date.new(2026, 12, 21))
    end
    assert_match(/CVE-2021-23337 in other-package/, error.message)

    other_cve = @finding.merge("VulnerabilityID" => "CVE-2021-00001")
    assert_raises(TrivyPolicy::PolicyError) do
      TrivyPolicy.enforce(@policy, { "Results" => [{ "Vulnerabilities" => [other_cve] }] }, today: Date.new(2026, 12, 21))
    end
  end

  def test_exception_does_not_cover_critical_severity
    critical = @finding.merge("Severity" => "CRITICAL")
    assert_raises(TrivyPolicy::PolicyError) do
      TrivyPolicy.enforce(@policy, { "Results" => [{ "Vulnerabilities" => [critical] }] }, today: Date.new(2026, 12, 21))
    end
  end

  def test_zap_report_allows_medium_and_fails_high
    report = {
      "@generated" => "2026-12-21T00:00:00Z",
      "site" => [{
        "@host" => "example.com",
        "alerts" => [
          { "riskdesc" => "Medium (High)", "riskcode" => "2", "name" => "CSP" },
          { "riskdesc" => "Low (Medium)", "riskcode" => "1", "name" => "Header" }
        ]
      }]
    }
    assert_output(/2 informational\/low\/medium warning/) do
      ZapReport.validate(report, expected_host: "example.com")
    end

    report["site"][0]["alerts"] << { "riskdesc" => "High (High)", "riskcode" => "3", "name" => "SQL injection" }
    assert_raises(ZapReport::ReportError) { ZapReport.validate(report, expected_host: "example.com") }
  end

  def test_zap_report_requires_target_evidence
    assert_raises(ZapReport::ReportError) do
      ZapReport.validate({ "@generated" => "now", "site" => [] }, expected_host: "example.com")
    end
  end

  def test_zap_report_rejects_malformed_alerts
    report = {
      "@generated" => "2026-12-21T00:00:00Z",
      "site" => [{ "@host" => "example.com", "alerts" => [{ "name" => "broken" }] }]
    }
    assert_raises(ZapReport::ReportError) do
      ZapReport.validate(report, expected_host: "example.com")
    end
  end
end
