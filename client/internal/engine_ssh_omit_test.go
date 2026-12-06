//go:build nb_omit_ssh

package internal

import (
	"errors"
	"testing"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

func TestUpdateSSHOmitted(t *testing.T) {
	enabled := &mgmProto.SSHConfig{SshEnabled: true}
	disabled := &mgmProto.SSHConfig{}

	e := &Engine{config: &EngineConfig{}}
	if err := e.updateSSH(enabled); err != nil {
		t.Fatalf("SSH server not allowed locally: got %v, want nil", err)
	}

	e.config.ServerSSHAllowed = true
	if err := e.updateSSH(disabled); err != nil {
		t.Fatalf("SSH server disabled by management: got %v, want nil", err)
	}
	if err := e.updateSSH(enabled); !errors.Is(err, errSSHServerOmitted) {
		t.Fatalf("SSH server requested: got %v, want %v", err, errSSHServerOmitted)
	}

	e.config.BlockInbound = true
	if err := e.updateSSH(enabled); err != nil {
		t.Fatalf("SSH server requested with inbound blocked: got %v, want nil", err)
	}
}
