# frozen_string_literal: true

require "json"
$LOAD_PATH.unshift(File.expand_path("../../sdks/ruby/lib", __dir__))
require "mailsentinel"

emails = %w[
  alice.smith@acme.example.com
  temp@mailinator.com
  security@acme.example.com
  dev+ci@gmail.com
  billing@gmai1.com
  login@gmaіl.com
  invalid-email
]

MailSentinel::Scanner.open({ timeout_ms: 1000, dns_resolver: "127.0.0.1:1", dnsbl_zones: [] }) do |scanner|
  puts "MailSentinel Ruby SDK v#{scanner.version}"
  emails.each do |email|
    res = scanner.check_email(email)
    puts JSON.generate(
      email: res["email"],
      syntax_valid: res["syntax_valid"],
      disposable: res["is_disposable"],
      role_based: res["is_role_based"],
      free_provider: res["is_free_provider"],
      plus_address: res["has_plus_address"],
      homoglyphs: (res["homoglyphs"] || []).size,
      similar_domains: (res["similar_domains"] || []).size,
      score: res["score"]["value"]
    )
  end
end
