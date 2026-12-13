//go:build cgo

// Package main compiles MailSentinel's standalone core library into a C-compatible
// shared library (libmailsentinel.so / libmailsentinel.dylib / mailsentinel.dll)
// usable from C, C++, Python, Node.js, Rust, Java, Ruby, C#, PHP, and any FFI host.
package main

/*
#include <stdlib.h>
#include <stdint.h>
*/
import "C"

import (
	"context"
	"unsafe"

	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

func main() {}

//export ms_version
func ms_version() *C.char {
	return C.CString(Version)
}

//export ms_free_string
func ms_free_string(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

//export ms_scanner_new
func ms_scanner_new(configJSON *C.char) C.uint64_t {
	var cfg string
	if configJSON != nil {
		cfg = C.GoString(configJSON)
	}
	id, err := defaultRegistry.newScanner(cfg)
	if err != nil {
		return 0
	}
	return C.uint64_t(id)
}

//export ms_scanner_free
func ms_scanner_free(handle C.uint64_t) {
	defaultRegistry.freeScanner(uint64(handle))
}

//export ms_check_email
func ms_check_email(handle C.uint64_t, email *C.char) *C.char {
	if email == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "email must not be null"))
	}
	addr := C.GoString(email)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.CheckEmail(ctx, addr)
	}))
}

//export ms_analyze_email
func ms_analyze_email(handle C.uint64_t, email *C.char) *C.char {
	if email == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "email must not be null"))
	}
	addr := C.GoString(email)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.AnalyzeEmail(ctx, addr)
	}))
}

//export ms_check_domain
func ms_check_domain(handle C.uint64_t, domain *C.char) *C.char {
	if domain == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "domain must not be null"))
	}
	dom := C.GoString(domain)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.CheckDomain(ctx, dom)
	}))
}

//export ms_analyze_domain
func ms_analyze_domain(handle C.uint64_t, domain *C.char) *C.char {
	if domain == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "domain must not be null"))
	}
	dom := C.GoString(domain)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.AnalyzeDomain(ctx, dom)
	}))
}

//export ms_check_ip
func ms_check_ip(handle C.uint64_t, ip *C.char) *C.char {
	if ip == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "ip must not be null"))
	}
	addr := C.GoString(ip)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.CheckIP(ctx, addr)
	}))
}

//export ms_check_spf
func ms_check_spf(handle C.uint64_t, domain *C.char) *C.char {
	if domain == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "domain must not be null"))
	}
	dom := C.GoString(domain)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.CheckSPF(ctx, dom)
	}))
}

//export ms_check_dkim
func ms_check_dkim(handle C.uint64_t, domain *C.char, selector *C.char) *C.char {
	if domain == nil || selector == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "domain and selector must not be null"))
	}
	dom := C.GoString(domain)
	sel := C.GoString(selector)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.CheckDKIM(ctx, dom, sel)
	}))
}

//export ms_check_dmarc
func ms_check_dmarc(handle C.uint64_t, domain *C.char) *C.char {
	if domain == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "domain must not be null"))
	}
	dom := C.GoString(domain)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.CheckDMARC(ctx, dom)
	}))
}

//export ms_check_mx
func ms_check_mx(handle C.uint64_t, domain *C.char) *C.char {
	if domain == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "domain must not be null"))
	}
	dom := C.GoString(domain)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.CheckMX(ctx, dom)
	}))
}

//export ms_check_reputation
func ms_check_reputation(handle C.uint64_t, target *C.char) *C.char {
	if target == nil {
		return C.CString(marshalError("INVALID_ARGUMENT", "target must not be null"))
	}
	tgt := C.GoString(target)
	return C.CString(defaultRegistry.runCheck(uint64(handle), func(ctx context.Context, s *ms.Scanner) (any, error) {
		return s.CheckReputation(ctx, tgt)
	}))
}
