require "date"
require "json"
require "yaml"

module TrivyPolicy
  class PolicyError < StandardError; end

  module_function

  def enforce(policy_document, report, today: Time.now.utc.to_date)
    policy = policy_document.fetch("policy")
    hard_gates = policy.fetch("hard_gates")
    exceptions = policy.fetch("exceptions", [])

    validate_gates!(hard_gates)
    validate_exceptions!(exceptions, today)
    hard_severities = hard_gates.filter_map do |gate|
      gate.fetch("severity") if gate.fetch("action") == "fail"
    end

    results = report.fetch("Results")
    raise PolicyError, "Trivy report Results must be a non-empty array" unless results.is_a?(Array) && !results.empty?

    applied_exceptions = []
    failures = results.flat_map do |result|
      vulnerabilities = result.fetch("Vulnerabilities", [])
      raise PolicyError, "Trivy report Vulnerabilities must be an array" unless vulnerabilities.is_a?(Array)

      vulnerabilities.filter_map do |finding|
        next unless hard_severities.include?(finding["Severity"])

        exception = exceptions.find do |candidate|
          candidate["action"] == "ignore" &&
            candidate["cve"] == finding["VulnerabilityID"] &&
            candidate["package"] == finding["PkgName"] &&
            candidate["severity"] == finding["Severity"]
        end
        if exception
          applied_exceptions << "#{exception["cve"]} (#{exception["package"]}, #{exception["severity"]})"
          next
        end

        "#{finding["Severity"]}: #{finding["VulnerabilityID"]} in #{finding["PkgName"]} #{finding["InstalledVersion"]}"
      end
    end

    raise PolicyError, "Hard-gate vulnerabilities found:\n#{failures.join("\n")}" unless failures.empty?

    applied_exceptions.uniq.each { |exception| puts "::warning::Approved exception applied: #{exception}" }
    puts "Trivy hard gate passed; active exception(s): #{exceptions.map { |exception| exception["cve"] }.join(", ")}"
  rescue KeyError => error
    raise PolicyError, "Invalid security policy or Trivy report: missing #{error.key.inspect}"
  end

  def validate_gates!(hard_gates)
    raise PolicyError, "Security policy hard_gates must be a non-empty array" unless hard_gates.is_a?(Array) && !hard_gates.empty?

    hard_gates.each do |gate|
      raise PolicyError, "Unsupported gate severity: #{gate["severity"].inspect}" unless %w[CRITICAL HIGH MEDIUM LOW].include?(gate["severity"])
      raise PolicyError, "Unsupported gate action: #{gate["action"].inspect}" unless %w[fail warn].include?(gate["action"])
    end
  end

  def validate_exceptions!(exceptions, today)
    raise PolicyError, "Security policy exceptions must be an array" unless exceptions.is_a?(Array)

    seen = []
    exceptions.each do |exception|
      cve = exception.fetch("cve")
      package = exception.fetch("package")
      severity = exception.fetch("severity")
      expiry = Date.iso8601(exception.fetch("expires_on").to_s)

      raise PolicyError, "Exception #{cve} is not an actionable ignore exception" unless exception["action"] == "ignore"
      raise PolicyError, "Invalid CVE identifier: #{cve}" unless cve.match?(/\ACVE-\d{4}-\d+\z/)
      raise PolicyError, "Exception #{cve} must specify a package" if package.to_s.empty?
      raise PolicyError, "Exception #{cve} must specify a hard-gate severity" unless %w[HIGH CRITICAL].include?(severity)
      raise PolicyError, "Duplicate exception for #{cve} and #{package}" if seen.include?([cve, package])

      seen << [cve, package]
      raise PolicyError, "Exception for #{cve} in #{package} expired on #{expiry}; remove or renew it" if expiry < today
    rescue Date::Error
      raise PolicyError, "Exception #{exception["cve"]} has an invalid expires_on date"
    rescue KeyError => error
      raise PolicyError, "Invalid exception: missing #{error.key.inspect}"
    end
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    policy = YAML.safe_load_file(ARGV.fetch(0), permitted_classes: [Date])
    report = JSON.parse(File.read(ARGV.fetch(1)))
    TrivyPolicy.enforce(policy, report)
  rescue TrivyPolicy::PolicyError, JSON::ParserError, Psych::Exception, Errno::ENOENT, IndexError => error
    warn "Trivy policy enforcement failed: #{error.message}"
    exit 1
  end
end
