package provisioning

import (
	"errors"
	"fmt"
	"time"
)

// RateLimitError indicates a request was rate-limited and should be retried.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("rate limit active, retry after %v", e.RetryAfter)
}

// AsRateLimitError checks if err is a RateLimitError and returns it.
func AsRateLimitError(err error) (*RateLimitError, bool) {
	var rateLimitErr *RateLimitError
	if errors.As(err, &rateLimitErr) {
		return rateLimitErr, true
	}
	return nil, false
}

// TemplateNotFoundError indicates the AAP template referenced by a resource
// does not exist. Providers surface it from template lookups so controllers
// can distinguish a definitively missing template from transient failures and
// stop retrying instead of looping forever.
type TemplateNotFoundError struct {
	Template string
}

func (e *TemplateNotFoundError) Error() string {
	return fmt.Sprintf("template %s not found", e.Template)
}

// AsTemplateNotFoundError checks if err is a TemplateNotFoundError and returns it.
func AsTemplateNotFoundError(err error) (*TemplateNotFoundError, bool) {
	var notFoundErr *TemplateNotFoundError
	if errors.As(err, &notFoundErr) {
		return notFoundErr, true
	}
	return nil, false
}
