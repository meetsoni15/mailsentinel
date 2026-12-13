#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mailsentinel.h"

int main(void) {
    char* ver = ms_version();
    if (!ver) {
        fprintf(stderr, "ms_version returned NULL\n");
        return 1;
    }
    printf("MailSentinel C SDK version: %s\n", ver);
    ms_free_string(ver);

    uint64_t scanner = ms_scanner_new("{\"timeout_ms\":2000,\"dnsbl_zones\":[]}");
    if (scanner == 0) {
        fprintf(stderr, "ms_scanner_new failed\n");
        return 1;
    }

    /* Disposable check works offline without network DNS */
    char* res = ms_check_email(scanner, "user@mailinator.com");
    if (!res || strstr(res, "\"ok\":true") == NULL || strstr(res, "\"is_disposable\":true") == NULL) {
        fprintf(stderr, "unexpected email check result: %s\n", res ? res : "NULL");
        ms_free_string(res);
        ms_scanner_free(scanner);
        return 1;
    }
    printf("Offline check ok: %.140s...\n", res);
    ms_free_string(res);

    /* Invalid syntax still produces structured envelope */
    char* bad = ms_check_email(scanner, "not-an-email");
    if (!bad) {
        ms_scanner_free(scanner);
        return 1;
    }
    printf("Invalid syntax check: %.120s...\n", bad);
    ms_free_string(bad);

    ms_scanner_free(scanner);
    return 0;
}
