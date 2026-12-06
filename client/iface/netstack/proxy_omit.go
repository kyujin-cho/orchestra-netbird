//go:build nb_omit_socks5

package netstack

import "errors"

const (
	DefaultSocks5Port = 1080
)

// errSocks5Omitted is returned when the SOCKS5 proxy is requested in a build
// that leaves it out. Set EnvSkipProxy to run netstack without the proxy.
var errSocks5Omitted = errors.New("SOCKS5 proxy is not available in this build (built with nb_omit_socks5); set " + EnvSkipProxy + "=true")

// Proxy is the netstack SOCKS5 proxy. Builds made with nb_omit_socks5 never
// create one.
type Proxy struct{}

// NewSocks5 always fails: this build has no SOCKS5 proxy.
func NewSocks5(Dialer) (*Proxy, error) {
	return nil, errSocks5Omitted
}

func (s *Proxy) ListenAndServe(string) error {
	return errSocks5Omitted
}

func (s *Proxy) Close() error {
	return nil
}
