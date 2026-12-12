package mailsentinel

import "errors"

// Sentinel errors returned by the Scanner methods.
var (
	// ErrInvalidEmail indicates the provided email address has invalid syntax.
	ErrInvalidEmail = errors.New("mailsentinel: invalid email address")

	// ErrInvalidDomain indicates the provided domain name is invalid.
	ErrInvalidDomain = errors.New("mailsentinel: invalid domain")

	// ErrInvalidIP indicates the provided IP address is invalid.
	ErrInvalidIP = errors.New("mailsentinel: invalid IP address")

	// ErrInvalidSelector indicates the provided DKIM selector is invalid.
	ErrInvalidSelector = errors.New("mailsentinel: invalid DKIM selector")

	// ErrDNSTimeout indicates a DNS lookup timed out.
	ErrDNSTimeout = errors.New("mailsentinel: DNS lookup timed out")

	// ErrDNSLookupFailed indicates a DNS lookup failed.
	ErrDNSLookupFailed = errors.New("mailsentinel: DNS lookup failed")

	// ErrNoRecord indicates no record was found for the lookup.
	ErrNoRecord = errors.New("mailsentinel: no record found")

	// ErrProviderError indicates a threat intelligence provider returned an error.
	ErrProviderError = errors.New("mailsentinel: provider error")

	// ErrProviderUnavailable indicates a threat intelligence provider is unavailable.
	ErrProviderUnavailable = errors.New("mailsentinel: provider unavailable")

	// ErrRateLimited indicates the operation was rate-limited.
	ErrRateLimited = errors.New("mailsentinel: rate limited")

	// ErrScannerClosed indicates the scanner has been closed and cannot accept new checks.
	ErrScannerClosed = errors.New("mailsentinel: scanner is closed")

	// ErrContextCanceled indicates the operation was canceled via context.
	ErrContextCanceled = errors.New("mailsentinel: context canceled")
)

// CheckError wraps an underlying error with additional context about the
// check that failed.
type CheckError struct {
	Op      string // Operation that failed (e.g., "CheckEmail", "CheckSPF")
	Target  string // Target of the check (e.g., email, domain, IP)
	Message string // Human-readable error description
	Err     error  // Underlying error
}

// Error implements the error interface.
func (e *CheckError) Error() string {
	if e.Err != nil {
		return "mailsentinel: " + e.Op + " " + e.Target + ": " + e.Message + ": " + e.Err.Error()
	}
	return "mailsentinel: " + e.Op + " " + e.Target + ": " + e.Message
}

// Unwrap returns the underlying error for errors.Is and errors.As.
func (e *CheckError) Unwrap() error {
	return e.Err
}
