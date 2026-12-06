//go:build nb_omit_capture

package embed

import (
	"errors"
	"testing"
)

func TestStartCaptureOmitted(t *testing.T) {
	c := &Client{}
	sess, err := c.StartCapture(CaptureOptions{})
	if !errors.Is(err, errCaptureOmitted) {
		t.Fatalf("got %v, want %v", err, errCaptureOmitted)
	}
	if sess != nil {
		t.Fatalf("got session %v, want nil", sess)
	}
}
