//go:build !nb_omit_capture

package internal

import (
	"errors"
	"fmt"

	"github.com/netbirdio/netbird/client/iface/device"
	"github.com/netbirdio/netbird/util/capture"
)

// kernelCapture captures packets on a kernel WireGuard interface, where no
// FilteredDevice exists to tap.
type kernelCapture = capture.AFPacketCapture

// startKernelCapture starts an AF_PACKET capture on ifaceName feeding pc.
func startKernelCapture(ifaceName string, pc device.PacketCapture) (*kernelCapture, error) {
	sess, ok := pc.(*capture.Session)
	if !ok {
		return nil, errors.New("filtered device not available and AF_PACKET requires *capture.Session")
	}

	afc := capture.NewAFPacketCapture(ifaceName, sess)
	if err := afc.Start(); err != nil { //nolint:staticcheck // always errors on non-Linux builds
		return nil, fmt.Errorf("start AF_PACKET capture on %s: %w", ifaceName, err)
	}
	return afc, nil
}
