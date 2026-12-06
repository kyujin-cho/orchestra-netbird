//go:build nb_omit_capture

package embed

import "errors"

// errCaptureOmitted is returned by StartCapture in a build that leaves packet
// capture out.
var errCaptureOmitted = errors.New("packet capture is not available in this build (built with nb_omit_capture)")

// CaptureSession represents an active packet capture. Builds made with
// nb_omit_capture never create one.
type CaptureSession struct{}

// Stop does nothing: no capture can be running in this build.
func (cs *CaptureSession) Stop() {}

// Stats returns zero counters.
func (cs *CaptureSession) Stats() CaptureStats { return CaptureStats{} }

// Done returns a closed channel.
func (cs *CaptureSession) Done() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

// StartCapture always fails: this build has no packet capture support.
func (c *Client) StartCapture(CaptureOptions) (*CaptureSession, error) {
	return nil, errCaptureOmitted
}
