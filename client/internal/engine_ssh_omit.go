//go:build nb_omit_ssh

package internal

import (
	"errors"

	log "github.com/sirupsen/logrus"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// errSSHServerOmitted is returned when the SSH server is requested in a build
// that leaves it out.
var errSSHServerOmitted = errors.New("SSH server is not available in this build (built with nb_omit_ssh)")

type sshServer interface{}

// updateSSH refuses to start the SSH server. It reports an error only when the
// server would have been started: allowed locally, enabled by management and
// inbound connections not blocked.
func (e *Engine) updateSSH(sshConf *mgmProto.SSHConfig) error {
	if e.config.BlockInbound || !e.config.ServerSSHAllowed || !sshConf.GetSshEnabled() {
		return nil
	}
	return errSSHServerOmitted
}

func (e *Engine) updateSSHServerAuth(sshAuth *mgmProto.SSHAuth) {
	if sshAuth == nil {
		return
	}
	log.Debugf("ignoring SSH auth push in a build without an SSH server (nb_omit_ssh): %d authorized users",
		len(sshAuth.GetAuthorizedUsers()))
}

func (e *Engine) stopSSHServer() error { return nil }

func (e *Engine) restartSSHListeners() error { return nil }
