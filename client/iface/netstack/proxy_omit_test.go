//go:build nb_omit_socks5

package netstack

import (
	"errors"
	"testing"
)

func TestNewSocks5Omitted(t *testing.T) {
	p, err := NewSocks5(nil)
	if !errors.Is(err, errSocks5Omitted) {
		t.Fatalf("got %v, want %v", err, errSocks5Omitted)
	}
	if p != nil {
		t.Fatalf("got proxy %v, want nil", p)
	}
}
