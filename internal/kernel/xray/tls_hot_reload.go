package xray

import (
	"crypto/tls"
	"errors"
	"strings"
	"sync/atomic"
)

// CertSet holds an immutable SNI -> *tls.Certificate snapshot swapped atomically
// during zero-reload TLS certificate rotation.
type CertSet struct {
	defaultCert *tls.Certificate
	bySNI       map[string]*tls.Certificate
}

type HotCertStore struct {
	current atomic.Pointer[CertSet]
}

func NewHotCertStore() *HotCertStore {
	return &HotCertStore{}
}

// Replace validates each cert/key pair and atomically publishes the new CertSet.
func (s *HotCertStore) Replace(pairs map[string][2][]byte, defaultName string) error {
	next := &CertSet{bySNI: make(map[string]*tls.Certificate, len(pairs))}
	for sni, pair := range pairs {
		cert, err := tls.X509KeyPair(pair[0], pair[1])
		if err != nil {
			return errors.New("invalid TLS certificate/key pair for hot reload")
		}
		key := strings.ToLower(strings.TrimSuffix(sni, "."))
		c := cert
		next.bySNI[key] = &c
		if next.defaultCert == nil || key == strings.ToLower(strings.TrimSuffix(defaultName, ".")) {
			next.defaultCert = &c
		}
	}
	if next.defaultCert == nil {
		return errors.New("at least one valid TLS certificate is required")
	}
	s.current.Store(next)
	return nil
}

// GetCertificate implements crypto/tls.Config.GetCertificate without locks.
func (s *HotCertStore) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	set := s.current.Load()
	if set == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	if hello != nil && hello.ServerName != "" {
		name := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
		if cert, ok := set.bySNI[name]; ok {
			return cert, nil
		}
	}
	return set.defaultCert, nil
}
