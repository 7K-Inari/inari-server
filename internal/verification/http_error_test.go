package verification

import (
	"errors"
	"testing"
)

func TestVerificationHTTPErrorMapsInvalidPromotionPolicyToUnprocessable(t *testing.T) {
	err := verificationHTTPError(errors.New("promotion policy requires distinct source and target instances"))
	withStatus, ok := err.(interface{ GetStatus() int })
	if !ok {
		t.Fatalf("verificationHTTPError returned %T without an HTTP status", err)
	}
	if got := withStatus.GetStatus(); got != 422 {
		t.Fatalf("verificationHTTPError status = %d, want 422", got)
	}
}
