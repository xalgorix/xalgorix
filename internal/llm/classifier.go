package llm

import (
	"net/http"
	"strings"
)

// ErrorClass represents the semantic categorization of an LLM provider error.
type ErrorClass string

const (
	// ErrorClassRateLimit represents temporary per-minute or per-day rate limits (RPM / TPM).
	ErrorClassRateLimit ErrorClass = "rate_limit"

	// ErrorClassQuotaExhausted represents exhausted account balance, credit limits, or billing locks.
	// Unlike standard rate limits, this will NOT resolve with transient backoff.
	ErrorClassQuotaExhausted ErrorClass = "quota_exhausted"

	// ErrorClassOverloaded represents provider-side capacity overload (e.g. Anthropic HTTP 529).
	ErrorClassOverloaded ErrorClass = "overloaded"

	// ErrorClassUnavailable represents a provider outage: a server error, or no answer at all.
	ErrorClassUnavailable ErrorClass = "unavailable"

	// ErrorClassContextWindow represents prompt length / token limit exceeding context window.
	ErrorClassContextWindow ErrorClass = "context_window"

	// ErrorClassAuth represents invalid API key, unauthenticated, or permission denied.
	ErrorClassAuth ErrorClass = "auth"

	// ErrorClassGeneric represents other unclassified or transient network errors.
	ErrorClassGeneric ErrorClass = "generic"
)

// ClassifiedError holds the error class and a descriptive detail message.
type ClassifiedError struct {
	Class   ErrorClass
	Message string
}

// ClassifyErrorString classifies an error string from an LLM call.
func ClassifyErrorString(rawErr string) ClassifiedError {
	errStr := strings.ToLower(rawErr)

	// 1. Context Window Overflow (takes precedence over generic 400s)
	if isContextWindowError(errStr) {
		return ClassifiedError{
			Class:   ErrorClassContextWindow,
			Message: "Context window overflow (prompt exceeds maximum model token limit)",
		}
	}

	// 1b. Structured provider error code is authoritative when present. A
	// transient per-minute rate-limit code (RPM/TPM) must not be reclassified as
	// quota exhaustion just because the human-readable message happens to contain
	// quota-ish wording — that misclassification made a recoverable 429 consume
	// the whole rate-limit wait budget and pause the scan, instead of a short
	// backoff + failover to another pooled key. "resource_exhausted" is left out
	// deliberately (some providers reuse it for genuine quota) so it still falls
	// through to the message-based checks below.
	switch diagnosticErrorCode(rawErr) {
	case "rate_limit_error", "rate_limit_exceeded", "tokens", "requests":
		return ClassifiedError{
			Class:   ErrorClassRateLimit,
			Message: "LLM provider rate limit exceeded (requests or tokens per minute)",
		}
	case "insufficient_quota", "quota_exceeded", "usage_limit_reached", "billing_not_active":
		return ClassifiedError{
			Class:   ErrorClassQuotaExhausted,
			Message: "LLM provider quota or credit balance exhausted (check account billing)",
		}
	case "overloaded_error":
		return ClassifiedError{
			Class:   ErrorClassOverloaded,
			Message: "LLM provider is temporarily overloaded (upstream capacity saturated)",
		}
	case "invalid_api_key", "unauthenticated", "permission_denied":
		// Some gateways wrap a refused key in a 500. It does not clear by waiting.
		return ClassifiedError{
			Class:   ErrorClassAuth,
			Message: "LLM provider authentication or permission error",
		}
	}

	// 2. Quota / Credit Exhaustion
	// Note: Quota errors sometimes return HTTP 429, HTTP 402, or HTTP 400 with a billing/quota body.
	if strings.Contains(errStr, "insufficient_quota") ||
		strings.Contains(errStr, "quota exceeded") ||
		strings.Contains(errStr, "exceeded your current quota") ||
		strings.Contains(errStr, "credit balance is too low") ||
		strings.Contains(errStr, "insufficient credits") ||
		strings.Contains(errStr, "out of credits") ||
		strings.Contains(errStr, "billing account") ||
		strings.Contains(errStr, "payment required") ||
		apiErrorHasStatus(errStr, 402) ||
		strings.Contains(errStr, "usage limit reached") ||
		strings.Contains(errStr, "plan limit exceeded") {
		return ClassifiedError{
			Class:   ErrorClassQuotaExhausted,
			Message: "LLM provider quota or credit balance exhausted (check account billing)",
		}
	}

	// 3. Provider Overloaded (HTTP 529 or overloaded message)
	if apiErrorHasStatus(errStr, 529) ||
		strings.Contains(errStr, "overloaded_error") ||
		strings.Contains(errStr, "engine is currently overloaded") ||
		strings.Contains(errStr, "temporarily overloaded") ||
		strings.Contains(errStr, "provider is overloaded") ||
		strings.Contains(errStr, "server is overloaded") ||
		strings.Contains(errStr, "upstream capacity exceeded") ||
		strings.Contains(errStr, "model is overloaded") {
		return ClassifiedError{
			Class:   ErrorClassOverloaded,
			Message: "LLM provider is temporarily overloaded (upstream capacity saturated)",
		}
	}

	// 4. Rate Limited (RPM / TPM)
	if isRateLimitError(errStr) {
		return ClassifiedError{
			Class:   ErrorClassRateLimit,
			Message: "LLM provider rate limit exceeded (requests or tokens per minute)",
		}
	}

	// 5. Outage. Checked before the permanent errors, because a request that timed
	// out reads like one that was canceled.
	if isUnavailableError(errStr) {
		return ClassifiedError{
			Class:   ErrorClassUnavailable,
			Message: "LLM provider is unavailable (server error, or no answer)",
		}
	}

	// 6. Auth / Permission errors
	if isNonRetryableLLMError(errStr) {
		return ClassifiedError{
			Class:   ErrorClassAuth,
			Message: "LLM provider authentication or permission error",
		}
	}

	return ClassifiedError{
		Class:   ErrorClassGeneric,
		Message: rawErr,
	}
}

// isUnavailableError reports whether a lowercase error text says that the
// provider failed to answer: a server error, a connection that could not be made
// or broke, or a request that timed out.
func isUnavailableError(errStr string) bool {
	if status := responseErrorStatus(errStr); status != 0 {
		return status >= http.StatusInternalServerError || status == http.StatusRequestTimeout
	}
	for _, permanent := range []string{
		"context canceled", // the scan was stopped
		"x509:", "unsupported protocol scheme", "http response to https client", "invalid header field",
	} {
		if strings.Contains(errStr, permanent) {
			return false
		}
	}
	// These are the texts the client puts around a transport failure, whatever
	// its cause, and the one for a connection that was never made.
	return strings.Contains(errStr, `request failed: post "`) ||
		strings.Contains(errStr, "failed to read response body:") ||
		strings.Contains(errStr, "error reading responses stream:") ||
		strings.Contains(errStr, "dial tcp")
}
