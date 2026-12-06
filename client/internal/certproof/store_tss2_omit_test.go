//go:build !js && nb_omit_tpm

package certproof

import (
	"errors"
	"testing"
)

func TestParseTSS2KeyOmitted(t *testing.T) {
	if _, err := parseTSS2Key(nil); !errors.Is(err, errTPMOmitted) {
		t.Fatalf("got %v, want %v", err, errTPMOmitted)
	}
}
