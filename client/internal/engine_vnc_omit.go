//go:build nb_omit_vnc

package internal

import (
	"errors"

	log "github.com/sirupsen/logrus"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// errVNCOmitted is returned when the VNC server is requested in a build that
// leaves it out.
var errVNCOmitted = errors.New("VNC server is not available in this build (built with nb_omit_vnc)")

type vncServer interface{}

// updateVNC refuses to start the VNC server. It reports an error only when the
// server is actually requested, so a client that never enables VNC stays
// quiet.
func (e *Engine) updateVNC() error {
	if !e.config.ServerVNCAllowed || e.config.BlockInbound {
		return nil
	}
	return errVNCOmitted
}

func (e *Engine) updateVNCServerAuth(auth *mgmProto.VNCAuth) {
	if auth == nil {
		return
	}
	log.Debugf("ignoring VNC auth push in a build without a VNC server (nb_omit_vnc): %d session pubkeys, %d authorized users",
		len(auth.GetSessionPubKeys()), len(auth.GetAuthorizedUsers()))
}

func (e *Engine) stopVNCServer() error { return nil }

func (e *Engine) restartVNCListeners() error { return nil }
