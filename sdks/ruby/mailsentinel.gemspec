Gem::Specification.new do |spec|
  spec.name          = "mailsentinel"
  spec.version       = "0.1.0"
  spec.authors       = ["MailSentinel Contributors"]
  spec.summary       = "Standalone in-process email reputation and authentication SDK powered by libmailsentinel"
  spec.homepage      = "https://github.com/meetsoni15/mailsentinel"
  spec.license       = "Apache-2.0"
  spec.required_ruby_version = ">= 3.0"

  spec.files         = Dir.glob("{lib,native,test}/**/*") + ["README.md"]
  spec.require_paths = ["lib"]

  spec.metadata["github_repo"] = "ssh://github.com/meetsoni15/mailsentinel"
end
