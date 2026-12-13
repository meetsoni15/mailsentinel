# frozen_string_literal: true

require "test/unit"
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "mailsentinel"

class MailSentinelRubyTest < Test::Unit::TestCase
  def test_offline_email_check
    MailSentinel::Scanner.open({ timeout_ms: 1000, dns_resolver: "127.0.0.1:1", dnsbl_zones: [] }) do |s|
      assert_false(s.version.empty?)

      res = s.check_email("alert@mailinator.com")
      assert_equal(true, res["syntax_valid"])
      assert_equal(true, res["is_disposable"])

      bad = s.check_email("not-an-email")
      assert_equal(false, bad["syntax_valid"])
    end
  end
end
