//go:build !js && nb_omit_tpm

package certproof

import (
	"crypto"
	"errors"
)

// tss2KeyPEMType is the PEM block type of a TPM 2.0 key file. Builds made with
// nb_omit_tpm leave the TPM library out, so such a key is refused.
const tss2KeyPEMType = "TSS2 PRIVATE KEY"

// errTPMOmitted is returned for a TPM-held key in a build without TPM support.
var errTPMOmitted = errors.New("TPM keys are not supported in this build (built with nb_omit_tpm)")

func parseTSS2Key([]byte) (crypto.Signer, error) {
	return nil, errTPMOmitted
}
