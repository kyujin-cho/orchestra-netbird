//go:build nb_omit_rosenpass

package rosenpass

import (
	"errors"
	"net"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// errOmitted is returned by NewManager in a build that leaves Rosenpass out.
var errOmitted = errors.New("rosenpass is not available in this build (built with nb_omit_rosenpass)")

// PresharedKeySetter is the interface for setting preshared keys on WireGuard peers.
type PresharedKeySetter interface {
	SetPresharedKey(peerKey string, psk wgtypes.Key, updateOnly bool) error
}

// Manager is the Rosenpass manager. Builds made with nb_omit_rosenpass never
// create one; its methods are safe to call on a nil Manager.
type Manager struct{}

// NewManager always fails: this build has no Rosenpass support, so enabling
// Rosenpass stops the engine from starting rather than running without the
// post-quantum key exchange.
func NewManager(*wgtypes.Key, string, wgtypes.Key) (*Manager, error) {
	return nil, errOmitted
}

func (m *Manager) GetPubKey() []byte { return nil }

func (m *Manager) GetAddress() *net.UDPAddr { return &net.UDPAddr{} }

func (m *Manager) Run() error { return errOmitted }

func (m *Manager) Close() error { return nil }

func (m *Manager) SetInterface(PresharedKeySetter) {}

func (m *Manager) OnConnected(string, []byte, string, string) {}

func (m *Manager) OnDisconnected(string) {}

func (m *Manager) IsPresharedKeyInitialized(string) bool { return false }
