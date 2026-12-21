require "json"

module ZapReport
  class ReportError < StandardError; end

  module_function

  def validate(report, expected_host:)
    raise ReportError, "ZAP report must be a JSON object" unless report.is_a?(Hash)

    sites = report.fetch("site")
    raise ReportError, "ZAP report contains no scanned sites" unless sites.is_a?(Array) && !sites.empty?

    site = sites.find { |candidate| candidate["@host"] == expected_host }
    raise ReportError, "ZAP report does not include expected target #{expected_host}" unless site

    alerts = site.fetch("alerts")
    raise ReportError, "ZAP report alerts must be an array" unless alerts.is_a?(Array)
    raise ReportError, "ZAP report has no scan timestamp" if report["@generated"].to_s.empty?

    alerts.each do |alert|
      raise ReportError, "ZAP report contains an invalid alert entry" unless alert.is_a?(Hash)

      risk_code = Integer(alert.fetch("riskcode").to_s, 10)
      risk_level = alert.fetch("riskdesc").to_s.split.first
      raise ReportError, "ZAP report contains an unsupported risk code #{risk_code}" unless (0..4).cover?(risk_code)
      raise ReportError, "ZAP report contains an unsupported risk level #{risk_level.inspect}" unless %w[Informational Low Medium High Critical].include?(risk_level)
      raise ReportError, "ZAP report contains an unnamed alert" if alert.fetch("name").to_s.empty?
    rescue ArgumentError, KeyError => error
      raise ReportError, "ZAP report contains a malformed alert: #{error.message}"
    end

    failures = alerts.select do |alert|
      risk = alert.fetch("riskdesc", "").split.first
      %w[High Critical].include?(risk) || alert.fetch("riskcode", "0").to_i >= 3
    end
    unless failures.empty?
      details = failures.map { |alert| "#{alert.fetch("riskdesc", "High")}: #{alert.fetch("name", "unnamed alert")}" }
      raise ReportError, "High/Critical ZAP findings:\n#{details.join("\n")}"
    end

    alerts.each do |alert|
      puts "::warning::ZAP #{alert.fetch("riskdesc", "Informational")}: #{alert.fetch("name", "unnamed alert")}"
    end
    puts "ZAP report verified for #{expected_host}: #{alerts.length} informational/low/medium warning finding(s); no High/Critical findings."
  rescue KeyError => error
    raise ReportError, "Invalid ZAP report: missing #{error.key.inspect}"
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    report = JSON.parse(File.read(ARGV.fetch(0)))
    ZapReport.validate(report, expected_host: ARGV.fetch(1))
  rescue ZapReport::ReportError, JSON::ParserError, Errno::ENOENT, IndexError => error
    warn "ZAP report verification failed: #{error.message}"
    exit 1
  end
end
