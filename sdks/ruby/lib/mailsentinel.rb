# frozen_string_literal: true

require "fiddle"
require "fiddle/import"
require "json"
require "rbconfig"

module MailSentinel
  class Error < StandardError
    attr_reader :code

    def initialize(code, message)
      @code = code
      super("#{code}: #{message}")
    end
  end

  module Native
    extend Fiddle::Importer

    def self.lib_filename
      case RbConfig::CONFIG["host_os"]
      when /darwin/i then "libmailsentinel.dylib"
      when /mswin|mingw|cygwin/i then "mailsentinel.dll"
      else "libmailsentinel.so"
      end
    end

    def self.find_library(explicit_path = nil)
      return explicit_path if explicit_path && !explicit_path.empty?
      return ENV["MAILSENTINEL_LIB_PATH"] if ENV["MAILSENTINEL_LIB_PATH"] && !ENV["MAILSENTINEL_LIB_PATH"].empty?

      fname = lib_filename
      arch = RbConfig::CONFIG["host_cpu"].downcase
      os_tag = case RbConfig::CONFIG["host_os"]
               when /darwin/i then "darwin"
               when /mswin|mingw|cygwin/i then "windows"
               else "linux"
               end
      arch_tag = case arch
                 when /arm64|aarch64/ then "arm64"
                 else "amd64"
                 end
      candidates = [
        File.expand_path("../native/#{os_tag}-#{arch_tag}/#{fname}", __dir__),
        File.expand_path("../native/#{fname}", __dir__),
        File.expand_path("../../../bin/#{fname}", __dir__),
        File.join(Dir.pwd, "bin", fname),
        "/usr/local/lib/#{fname}",
        "/usr/lib/#{fname}"
      ]
      candidates.find { |p| File.file?(p) } || fname
    end

    def self.load!(lib_path = nil)
      return if @loaded

      dlload find_library(lib_path)
      extern "void* ms_version()"
      extern "void ms_free_string(void*)"
      extern "uint64_t ms_scanner_new(const char*)"
      extern "void ms_scanner_free(uint64_t)"
      extern "void* ms_check_email(uint64_t, const char*)"
      extern "void* ms_analyze_email(uint64_t, const char*)"
      extern "void* ms_check_domain(uint64_t, const char*)"
      extern "void* ms_analyze_domain(uint64_t, const char*)"
      extern "void* ms_check_ip(uint64_t, const char*)"
      extern "void* ms_check_spf(uint64_t, const char*)"
      extern "void* ms_check_dkim(uint64_t, const char*, const char*)"
      extern "void* ms_check_dmarc(uint64_t, const char*)"
      extern "void* ms_check_mx(uint64_t, const char*)"
      extern "void* ms_check_reputation(uint64_t, const char*)"
      @loaded = true
    end

    def self.take_string(ptr)
      return "" if ptr.nil? || ptr.null?

      ptr.to_s
    ensure
      ms_free_string(ptr) unless ptr.nil? || ptr.null?
    end
  end

  class Scanner
    def initialize(config = {}, lib_path: nil)
      Native.load!(lib_path)
      @handle = Native.ms_scanner_new(JSON.generate(config))
      raise Error.new("INIT_FAILED", "failed to initialize MailSentinel scanner") if @handle.zero?
    end

    def self.open(config = {}, lib_path: nil)
      scanner = new(config, lib_path: lib_path)
      return scanner unless block_given?

      begin
        yield scanner
      ensure
        scanner.close
      end
    end

    def close
      return if @handle.nil? || @handle.zero?

      Native.ms_scanner_free(@handle)
      @handle = 0
    end

    def version
      Native.take_string(Native.ms_version)
    end

    def check_email(email)        = invoke(:ms_check_email, email)
    def analyze_email(email)      = invoke(:ms_analyze_email, email)
    def check_domain(domain)      = invoke(:ms_check_domain, domain)
    def analyze_domain(domain)    = invoke(:ms_analyze_domain, domain)
    def check_ip(ip)              = invoke(:ms_check_ip, ip)
    def check_spf(domain)         = invoke(:ms_check_spf, domain)
    def check_dmarc(domain)       = invoke(:ms_check_dmarc, domain)
    def check_mx(domain)          = invoke(:ms_check_mx, domain)
    def check_reputation(target)  = invoke(:ms_check_reputation, target)

    def check_dkim(domain, selector)
      raw = Native.take_string(Native.ms_check_dkim(@handle, domain, selector))
      unwrap(raw)
    end

    private

    def invoke(sym, arg)
      raw = Native.take_string(Native.public_send(sym, @handle, arg))
      unwrap(raw)
    end

    def unwrap(raw)
      env = JSON.parse(raw)
      unless env["ok"]
        err = env["error"] || {}
        raise Error.new(err.fetch("code", "UNKNOWN_ERROR"), err.fetch("message", "check failed"))
      end
      env["data"]
    end
  end
end
