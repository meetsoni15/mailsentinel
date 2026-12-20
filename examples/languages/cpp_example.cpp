#include <iostream>
#include "mailsentinel.hpp"

int main() {
    mailsentinel::Scanner scanner(R"({"timeout_ms":1000,"dns_resolver":"127.0.0.1:1","dnsbl_zones":[]})");

    const char* emails[] = {
        "alice.smith@acme.example.com",
        "temp@mailinator.com",
        "security@acme.example.com",
        "dev+ci@gmail.com",
        "invalid-email"
    };

    for (const char* addr : emails) {
        std::cout << scanner.check_email(addr) << "\n";
    }
    return 0;
}
