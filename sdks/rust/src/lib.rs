//! Standalone in-process MailSentinel SDK powered by `libmailsentinel`.

use std::ffi::{CStr, CString};
use std::fmt;
use std::os::raw::c_char;

extern "C" {
    fn ms_version() -> *mut c_char;
    fn ms_free_string(s: *mut c_char);
    fn ms_scanner_new(config_json: *const c_char) -> u64;
    fn ms_scanner_free(handle: u64);
    fn ms_check_email(handle: u64, email: *const c_char) -> *mut c_char;
    fn ms_analyze_email(handle: u64, email: *const c_char) -> *mut c_char;
    fn ms_check_domain(handle: u64, domain: *const c_char) -> *mut c_char;
    fn ms_analyze_domain(handle: u64, domain: *const c_char) -> *mut c_char;
    fn ms_check_ip(handle: u64, ip: *const c_char) -> *mut c_char;
    fn ms_check_spf(handle: u64, domain: *const c_char) -> *mut c_char;
    fn ms_check_dkim(handle: u64, domain: *const c_char, selector: *const c_char) -> *mut c_char;
    fn ms_check_dmarc(handle: u64, domain: *const c_char) -> *mut c_char;
    fn ms_check_mx(handle: u64, domain: *const c_char) -> *mut c_char;
    fn ms_check_reputation(handle: u64, target: *const c_char) -> *mut c_char;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailSentinelError {
    pub message: String,
}

impl fmt::Display for MailSentinelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MailSentinel error: {}", self.message)
    }
}

impl std::error::Error for MailSentinelError {}

/// Thread-safe handle to an in-process MailSentinel scanner.
pub struct Scanner {
    handle: u64,
}

unsafe impl Send for Scanner {}
unsafe impl Sync for Scanner {}

impl Scanner {
    /// Initializes a new Scanner using optional JSON configuration (e.g. `"{}"`).
    pub fn new(config_json: &str) -> Result<Self, MailSentinelError> {
        let c_cfg = CString::new(config_json).map_err(|e| MailSentinelError {
            message: e.to_string(),
        })?;
        let handle = unsafe { ms_scanner_new(c_cfg.as_ptr()) };
        if handle == 0 {
            return Err(MailSentinelError {
                message: "ms_scanner_new failed".to_string(),
            });
        }
        Ok(Self { handle })
    }

    pub fn version() -> String {
        unsafe { take_c_string(ms_version()) }
    }

    pub fn check_email(&self, email: &str) -> Result<String, MailSentinelError> {
        self.call1(ms_check_email, email)
    }

    pub fn analyze_email(&self, email: &str) -> Result<String, MailSentinelError> {
        self.call1(ms_analyze_email, email)
    }

    pub fn check_domain(&self, domain: &str) -> Result<String, MailSentinelError> {
        self.call1(ms_check_domain, domain)
    }

    pub fn analyze_domain(&self, domain: &str) -> Result<String, MailSentinelError> {
        self.call1(ms_analyze_domain, domain)
    }

    pub fn check_ip(&self, ip: &str) -> Result<String, MailSentinelError> {
        self.call1(ms_check_ip, ip)
    }

    pub fn check_spf(&self, domain: &str) -> Result<String, MailSentinelError> {
        self.call1(ms_check_spf, domain)
    }

    pub fn check_dkim(&self, domain: &str, selector: &str) -> Result<String, MailSentinelError> {
        let c_dom = CString::new(domain).map_err(|e| MailSentinelError {
            message: e.to_string(),
        })?;
        let c_sel = CString::new(selector).map_err(|e| MailSentinelError {
            message: e.to_string(),
        })?;
        let raw = unsafe { take_c_string(ms_check_dkim(self.handle, c_dom.as_ptr(), c_sel.as_ptr())) };
        unwrap_envelope(raw)
    }

    pub fn check_dmarc(&self, domain: &str) -> Result<String, MailSentinelError> {
        self.call1(ms_check_dmarc, domain)
    }

    pub fn check_mx(&self, domain: &str) -> Result<String, MailSentinelError> {
        self.call1(ms_check_mx, domain)
    }

    pub fn check_reputation(&self, target: &str) -> Result<String, MailSentinelError> {
        self.call1(ms_check_reputation, target)
    }

    fn call1(
        &self,
        func: unsafe extern "C" fn(u64, *const c_char) -> *mut c_char,
        arg: &str,
    ) -> Result<String, MailSentinelError> {
        let c_arg = CString::new(arg).map_err(|e| MailSentinelError {
            message: e.to_string(),
        })?;
        let raw = unsafe { take_c_string(func(self.handle, c_arg.as_ptr())) };
        unwrap_envelope(raw)
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe { ms_scanner_free(self.handle) };
            self.handle = 0;
        }
    }
}

unsafe fn take_c_string(ptr: *mut c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let out = CStr::from_ptr(ptr).to_string_lossy().into_owned();
    ms_free_string(ptr);
    out
}

fn unwrap_envelope(raw: String) -> Result<String, MailSentinelError> {
    if raw.contains("\"ok\":false") {
        return Err(MailSentinelError { message: raw });
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_disposable_email_check() {
        assert!(!Scanner::version().is_empty());
        let scanner =
            Scanner::new(r#"{"timeout_ms":1000,"dns_resolver":"127.0.0.1:1","dnsbl_zones":[]}"#)
                .expect("scanner init");
        let res = scanner
            .check_email("alert@mailinator.com")
            .expect("check email");
        assert!(res.contains("\"syntax_valid\":true"));
        assert!(res.contains("\"is_disposable\":true"));
    }
}
