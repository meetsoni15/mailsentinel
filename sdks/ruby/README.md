# MailSentinel Ruby SDK

Zero-dependency Ruby gem using stdlib `Fiddle` + `libmailsentinel`.

## Installation from GitHub Packages

Add to `Gemfile`:

```ruby
source "https://rubygems.pkg.github.com/meetsoni15" do
  gem "mailsentinel", "~> 0.1.0"
end
```

## Usage

```ruby
require "mailsentinel"

MailSentinel::Scanner.open(timeout_ms: 5000) do |scanner|
  res = scanner.check_email("user@mailinator.com")
  puts "#{res['syntax_valid']} disposable=#{res['is_disposable']}"
end
```
