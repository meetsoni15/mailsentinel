#ifndef MAILSENTINEL_HPP
#define MAILSENTINEL_HPP

#include "mailsentinel.h"
#include <stdexcept>
#include <string>
#include <utility>

namespace mailsentinel {

class Scanner {
public:
    explicit Scanner(const std::string& config_json = "{}")
        : handle_(ms_scanner_new(config_json.c_str())) {
        if (handle_ == 0) {
            throw std::runtime_error("failed to initialize MailSentinel scanner");
        }
    }

    ~Scanner() { close(); }

    Scanner(const Scanner&) = delete;
    Scanner& operator=(const Scanner&) = delete;

    Scanner(Scanner&& other) noexcept : handle_(other.handle_) {
        other.handle_ = 0;
    }

    Scanner& operator=(Scanner&& other) noexcept {
        if (this != &other) {
            close();
            handle_ = other.handle_;
            other.handle_ = 0;
        }
        return *this;
    }

    void close() noexcept {
        if (handle_ != 0) {
            ms_scanner_free(handle_);
            handle_ = 0;
        }
    }

    std::string check_email(const std::string& email) const {
        return take_string(ms_check_email(handle_, email.c_str()));
    }

    std::string analyze_email(const std::string& email) const {
        return take_string(ms_analyze_email(handle_, email.c_str()));
    }

    std::string check_domain(const std::string& domain) const {
        return take_string(ms_check_domain(handle_, domain.c_str()));
    }

    std::string analyze_domain(const std::string& domain) const {
        return take_string(ms_analyze_domain(handle_, domain.c_str()));
    }

    std::string check_ip(const std::string& ip) const {
        return take_string(ms_check_ip(handle_, ip.c_str()));
    }

    std::string check_spf(const std::string& domain) const {
        return take_string(ms_check_spf(handle_, domain.c_str()));
    }

    std::string check_dkim(const std::string& domain, const std::string& selector) const {
        return take_string(ms_check_dkim(handle_, domain.c_str(), selector.c_str()));
    }

    std::string check_dmarc(const std::string& domain) const {
        return take_string(ms_check_dmarc(handle_, domain.c_str()));
    }

    std::string check_mx(const std::string& domain) const {
        return take_string(ms_check_mx(handle_, domain.c_str()));
    }

    std::string check_reputation(const std::string& target) const {
        return take_string(ms_check_reputation(handle_, target.c_str()));
    }

private:
    static std::string take_string(char* ptr) {
        if (!ptr) {
            return {};
        }
        std::string out(ptr);
        ms_free_string(ptr);
        return out;
    }

    uint64_t handle_{0};
};

} // namespace mailsentinel

#endif /* MAILSENTINEL_HPP */
