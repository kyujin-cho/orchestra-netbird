//go:build nb_omit_rosenpass

package rosenpass

import (
	"errors"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestNewManagerOmitted(t *testing.T) {
	m, err := NewManager(nil, "wt0", wgtypes.Key{})
	if !errors.Is(err, errOmitted) {
		t.Fatalf("got %v, want %v", err, errOmitted)
	}
	if m != nil {
		t.Fatalf("got manager %v, want nil", m)
	}
}
