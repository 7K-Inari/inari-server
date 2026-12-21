package audit

import (
	"encoding/json"
	"errors"
)

type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

// Permanent marks an error as a deterministic handler failure.
func Permanent(err error) error {
	if err == nil || IsPermanent(err) {
		return err
	}
	return permanentError{err: err}
}

// IsPermanent reports whether err is explicitly permanent or a JSON decoding error.
// Unknown errors deliberately remain transient so dependency outages cannot dead-letter work.
func IsPermanent(err error) bool {
	if err == nil {
		return false
	}
	var marked permanentError
	if errors.As(err, &marked) {
		return true
	}
	var syntax *json.SyntaxError
	var typeError *json.UnmarshalTypeError
	var invalid *json.InvalidUnmarshalError
	return errors.As(err, &syntax) || errors.As(err, &typeError) || errors.As(err, &invalid)
}
