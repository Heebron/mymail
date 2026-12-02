package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"mymail/config"
)

// peerCertificateStore holds SMTP server certificates for a remote-only split
// instance. Certificates are seeded from local configuration until the first
// update arrives from the split local.
type peerCertificateStore struct {
	mu             sync.RWMutex
	seeded         []tls.Certificate
	received       []tls.Certificate
	refreshPending bool
	validReceived  int
	rejected       int
	hostname       string
	logger         *slog.Logger
	now            func() time.Time
}

func newPeerCertificateStore(hostname string, logger *slog.Logger) *peerCertificateStore {
	return &peerCertificateStore{hostname: hostname, logger: logger, now: time.Now}
}

// Seed installs the startup certificate set used until the split local sends
// its first certificate update.
func (s *peerCertificateStore) Seed(certificates []tls.Certificate) {
	seeded := make([]tls.Certificate, len(certificates))
	copy(seeded, certificates)
	for index := range seeded {
		ensureCertificateLeaf(&seeded[index])
	}
	s.mu.Lock()
	s.seeded = seeded
	s.mu.Unlock()
}

// BeginRefresh causes the next accepted certificate to start a fresh received
// set, removing certificates that were deleted from the local configuration.
func (s *peerCertificateStore) BeginRefresh() {
	s.mu.Lock()
	s.refreshPending = true
	s.validReceived = 0
	s.rejected = 0
	s.mu.Unlock()
}

// Set validates and installs a certificate received from the split local. An
// invalid pair leaves the currently served set unchanged.
func (s *peerCertificateStore) Set(certPEM, keyPEM []byte) error {
	err := s.set(certPEM, keyPEM)
	s.mu.Lock()
	if err != nil {
		s.rejected++
	} else {
		s.validReceived++
	}
	s.mu.Unlock()
	return err
}

func (s *peerCertificateStore) set(certPEM, keyPEM []byte) error {
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("invalid TLS certificate or private key: %w", err)
	}
	if err := ensureCertificateLeaf(&certificate); err != nil {
		return fmt.Errorf("parse TLS certificate: %w", err)
	}
	leaf := certificate.Leaf
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("TLS certificate %q is not valid until %s", leaf.Subject.String(), leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("TLS certificate %q expired at %s", leaf.Subject.String(), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	s.mu.Lock()
	if s.refreshPending {
		s.received = nil
		s.refreshPending = false
	}
	identity := certificateIdentity(&certificate)
	replaced := false
	for index := range s.received {
		if certificateIdentity(&s.received[index]) == identity {
			s.received[index] = certificate
			replaced = true
			break
		}
	}
	if !replaced {
		s.received = append(s.received, certificate)
	}
	s.mu.Unlock()
	if s.logger != nil {
		s.logger.Info("TLS certificate received from split local",
			"subject_dn", leaf.Subject.String(),
			"subject_alt_names", certificateSANs(leaf),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339),
		)
		warnTLSCertificateExpiration(s.logger, leaf, now, "source", "split local")
	}
	return nil
}

// CompleteRefresh logs and resets the certificate counts for the completed
// update from the split local.
func (s *peerCertificateStore) CompleteRefresh() {
	s.mu.Lock()
	validReceived, rejected := s.validReceived, s.rejected
	s.validReceived = 0
	s.rejected = 0
	s.mu.Unlock()
	if s.logger != nil {
		s.logger.Info("TLS certificate update from split local complete",
			"valid_certificates", validReceived,
			"rejected_certificates", rejected,
		)
	}
}

func ensureCertificateLeaf(certificate *tls.Certificate) error {
	if certificate.Leaf != nil {
		return nil
	}
	if len(certificate.Certificate) == 0 {
		return errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return err
	}
	certificate.Leaf = leaf
	return nil
}

func certificateIdentity(certificate *tls.Certificate) string {
	if certificate == nil || certificate.Leaf == nil {
		return ""
	}
	leaf := certificate.Leaf
	names := make([]string, 0, len(leaf.DNSNames))
	for _, name := range leaf.DNSNames {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name != "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(leaf.Subject.CommonName), "."))
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return strings.Join(names, "\x00") + "\x01" + reflect.TypeOf(certificate.PrivateKey).String()
}

// GetCertificate implements tls.Config.GetCertificate.
func (s *peerCertificateStore) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	certificates := s.received
	if len(certificates) == 0 {
		certificates = s.seeded
	}
	if len(certificates) == 0 {
		return nil, errors.New("no TLS certificate is available")
	}
	if len(s.received) > 0 && s.hostname != "" && !receivedCertificateMatchesHostname(s.received, s.hostname) && s.logger != nil {
		s.logger.Warn("TLS certificates received from split local do not match hostname",
			"hostname", s.hostname,
			"subjects", certificateSubjects(s.received),
		)
	}
	if hello != nil {
		for index := range certificates {
			if hello.SupportsCertificate(&certificates[index]) == nil {
				return &certificates[index], nil
			}
		}
	}
	return &certificates[0], nil
}

func receivedCertificateMatchesHostname(certificates []tls.Certificate, hostname string) bool {
	for index := range certificates {
		if certificates[index].Leaf != nil && certificates[index].Leaf.VerifyHostname(hostname) == nil {
			return true
		}
	}
	return false
}

func certificateSubjects(certificates []tls.Certificate) []string {
	subjects := make([]string, 0, len(certificates))
	for index := range certificates {
		if certificates[index].Leaf != nil {
			subjects = append(subjects, certificates[index].Leaf.Subject.String())
		}
	}
	return subjects
}

// Available reports whether a certificate is ready to be served.
func (s *peerCertificateStore) Available() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.received) > 0 || len(s.seeded) > 0
}

// sendSplitTLSCertificate reads and sends each configured SMTP certificate pair
// to the remote. Files are read on every call so renewals are picked up when
// the split link reconnects. Private keys are only sent over a verified link.
func sendSplitTLSCertificate(cfg *config.Config, send func(certPEM, keyPEM []byte) error, done func() error, logger *slog.Logger) error {
	pairs := cfg.TLSCertificateFiles()
	if len(pairs) == 0 {
		return nil
	}
	if cfg.SplitInsecureSkipVerify {
		if logger != nil {
			logger.Warn("split TLS certificates not sent to remote because split_insecure_skip_verify is enabled; configure server_certs entries on the remote instead",
				"address", cfg.SplitConnect)
		}
		return nil
	}

	var sendErrors []error
	primaryConfigured := strings.TrimSpace(cfg.TLSCertFile) != "" || strings.TrimSpace(cfg.TLSKeyFile) != ""
	for index, pair := range pairs {
		label := fmt.Sprintf("server_certs[%d]", index)
		if primaryConfigured && index == 0 {
			label = "tls_cert_file"
		} else if primaryConfigured {
			label = fmt.Sprintf("server_certs[%d]", index-1)
		}
		certPEM, err := os.ReadFile(pair.Cert)
		if err != nil {
			sendErrors = append(sendErrors, fmt.Errorf("read %s cert: %w", label, err))
			continue
		}
		keyPEM, err := os.ReadFile(pair.Key)
		if err != nil {
			sendErrors = append(sendErrors, fmt.Errorf("read %s key: %w", label, err))
			continue
		}
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			sendErrors = append(sendErrors, fmt.Errorf("load %s cert and key: %w", label, err))
			continue
		}
		if err := send(certPEM, keyPEM); err != nil {
			sendErrors = append(sendErrors, fmt.Errorf("send %s cert: %w", label, err))
		}
	}
	if done != nil {
		if err := done(); err != nil {
			sendErrors = append(sendErrors, fmt.Errorf("send certificate set completion: %w", err))
		}
	}
	return errors.Join(sendErrors...)
}
