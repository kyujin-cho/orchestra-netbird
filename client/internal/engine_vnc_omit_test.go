//go:build nb_omit_vnc

package internal

import (
	"errors"
	"testing"
)

func TestUpdateVNCOmitted(t *testing.T) {
	e := &Engine{config: &EngineConfig{}}
	if err := e.updateVNC(); err != nil {
		t.Fatalf("VNC not requested: got %v, want nil", err)
	}

	e.config.ServerVNCAllowed = true
	if err := e.updateVNC(); !errors.Is(err, errVNCOmitted) {
		t.Fatalf("VNC requested: got %v, want %v", err, errVNCOmitted)
	}

	e.config.BlockInbound = true
	if err := e.updateVNC(); err != nil {
		t.Fatalf("VNC requested with inbound blocked: got %v, want nil", err)
	}
}
