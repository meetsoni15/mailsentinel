#ifndef MAILSENTINEL_H
#define MAILSENTINEL_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns library semantic version string. Caller must free with ms_free_string. */
extern char* ms_version(void);

/* Frees a string returned by any ms_* function. Safe on NULL. */
extern void ms_free_string(char* s);

/*
 * Creates a thread-safe Scanner instance configured via optional JSON
 * (pass NULL or "{}" for defaults). Returns non-zero handle on success, 0 on error.
 */
extern uint64_t ms_scanner_new(const char* config_json);

/* Closes and releases a Scanner handle created by ms_scanner_new. */
extern void ms_scanner_free(uint64_t handle);

/*
 * All ms_check_* and ms_analyze_* functions return a heap-allocated JSON string:
 *   {"ok":true,"data":{...}}  or  {"ok":false,"error":{"code":"...","message":"..."}}
 * Caller MUST free the returned pointer with ms_free_string().
 */
extern char* ms_check_email(uint64_t handle, const char* email);
extern char* ms_analyze_email(uint64_t handle, const char* email);
extern char* ms_check_domain(uint64_t handle, const char* domain);
extern char* ms_analyze_domain(uint64_t handle, const char* domain);
extern char* ms_check_ip(uint64_t handle, const char* ip);
extern char* ms_check_spf(uint64_t handle, const char* domain);
extern char* ms_check_dkim(uint64_t handle, const char* domain, const char* selector);
extern char* ms_check_dmarc(uint64_t handle, const char* domain);
extern char* ms_check_mx(uint64_t handle, const char* domain);
extern char* ms_check_reputation(uint64_t handle, const char* target);

#ifdef __cplusplus
}
#endif

#endif /* MAILSENTINEL_H */
