//go:build nb_omit_capture

package internal

import (
	"errors"

	"github.com/netbirdio/netbird/client/iface/device"
)

// errCaptureOmitted is returned when a packet capture needs util/capture in a
// build that leaves it out.
var errCaptureOmitted = errors.New("packet capture is not available in this build (built with nb_omit_capture)")

// kernelCapture is never instantiated: AF_PACKET capture needs util/capture.
type kernelCapture struct{}

func (*kernelCapture) Stop() {}

func startKernelCapture(string, device.PacketCapture) (*kernelCapture, error) {
	return nil, errCaptureOmitted
}
