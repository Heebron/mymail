package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mymail/config"
)

func writeTestPeerCertificate(t *testing.T, commonName string, dnsNames []string, notAfter time.Time) (certFile, keyFile string, certPEM, keyPEM []byte) {
	t.Helper()
	dir := t.TempDir()
	certFile = filepath.Join(dir, "tls.crt")
	keyFile = filepath.Join(dir, "tls.key")
	certificate := generateTestTLSCertificateWithExpiry(t, pkix.Name{CommonName: commonName}, dnsNames, nil, nil, nil, notAfter)
	writeTestTLSCertificatePair(t, certFile, keyFile, certificate)
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err = os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, certPEM, keyPEM
}

func servedCommonName(t *testing.T, store *peerCertificateStore) string {
	t.Helper()
	certificate, err := store.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate() error = %v", err)
	}
	return certificate.Leaf.Subject.CommonName
}

func peerCertificateLogRecords(t *testing.T, logs string) []map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(logs), "\n")
	records := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decode peer certificate log: %v; line: %s", err, line)
		}
		records = append(records, record)
	}
	return records
}

func TestPeerCertificateStoreInstallsReceivedCertificate(t *testing.T) {
	var logs bytes.Buffer
	store := newPeerCertificateStore("smtp.example.test", slog.New(slog.NewJSONHandler(&logs, nil)))
	if store.Available() {
		t.Fatal("Available() = true before a certificate was received")
	}
	if _, err := store.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("GetCertificate() succeeded before a certificate was received")
	}

	_, _, certPEM, keyPEM := writeTestPeerCertificate(t, "smtp.example.test", []string{"smtp.example.test"}, time.Now().Add(90*24*time.Hour))
	if err := store.Set(certPEM, keyPEM); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if !store.Available() {
		t.Fatal("Available() = false after a certificate was received")
	}
	if got := servedCommonName(t, store); got != "smtp.example.test" {
		t.Fatalf("served certificate CN = %q, want smtp.example.test", got)
	}
	records := peerCertificateLogRecords(t, logs.String())
	if len(records) != 1 || records[0]["msg"] != "TLS certificate received from split local" {
		t.Fatalf("received certificate log = %#v", records)
	}
	if _, ok := records[0]["tls_cert_file"]; ok {
		t.Fatalf("received certificate log has tls_cert_file: %#v", records[0])
	}
	if records[0]["subject_dn"] != "CN=smtp.example.test" {
		t.Fatalf("received certificate subject_dn = %v", records[0]["subject_dn"])
	}
	if _, ok := records[0]["received_subject_dns"]; ok {
		t.Fatalf("received certificate log repeats received_subject_dns: %#v", records[0])
	}
	if strings.Contains(logs.String(), "PRIVATE KEY") {
		t.Fatalf("private key material was logged: %s", logs.String())
	}
	if strings.Contains(logs.String(), "does not match hostname") {
		t.Fatalf("matching certificate logged a hostname warning: %s", logs.String())
	}
}

func TestPeerCertificateStoreLogsEachCertificateAndSummary(t *testing.T) {
	var logs bytes.Buffer
	store := newPeerCertificateStore("smtp.example.test", slog.New(slog.NewJSONHandler(&logs, nil)))
	store.BeginRefresh()
	for _, commonName := range []string{"first.example.test", "second.example.test"} {
		_, _, certPEM, keyPEM := writeTestPeerCertificate(t, commonName, []string{commonName}, time.Now().Add(90*24*time.Hour))
		if err := store.Set(certPEM, keyPEM); err != nil {
			t.Fatalf("Set(%q) error = %v", commonName, err)
		}
	}
	if err := store.Set([]byte("invalid certificate"), []byte("invalid key")); err == nil {
		t.Fatal("Set(invalid) succeeded, want a certificate validation error")
	}
	store.CompleteRefresh()

	_, _, replacementCert, replacementKey := writeTestPeerCertificate(t, "refreshed.example.test", []string{"refreshed.example.test"}, time.Now().Add(90*24*time.Hour))
	store.BeginRefresh()
	if err := store.Set(replacementCert, replacementKey); err != nil {
		t.Fatalf("Set(refreshed) error = %v", err)
	}
	store.CompleteRefresh()

	records := peerCertificateLogRecords(t, logs.String())
	if len(records) != 5 {
		t.Fatalf("certificate update log records = %d, want 5: %s", len(records), logs.String())
	}
	for index, wantDN := range []string{"CN=first.example.test", "CN=second.example.test", "CN=refreshed.example.test"} {
		recordIndex := index
		if index == 2 {
			recordIndex = 3
		}
		record := records[recordIndex]
		if record["msg"] != "TLS certificate received from split local" || record["subject_dn"] != wantDN {
			t.Errorf("certificate log %d = %#v, want subject_dn %q", recordIndex, record, wantDN)
		}
		if _, ok := record["received_subject_dns"]; ok {
			t.Errorf("certificate log %d repeats received_subject_dns: %#v", recordIndex, record)
		}
	}
	for index, want := range []struct {
		valid, rejected float64
	}{{valid: 2, rejected: 1}, {valid: 1, rejected: 0}} {
		recordIndex := 2
		if index == 1 {
			recordIndex = 4
		}
		record := records[recordIndex]
		if record["msg"] != "TLS certificate update from split local complete" || record["valid_certificates"] != want.valid || record["rejected_certificates"] != want.rejected {
			t.Errorf("certificate summary %d = %#v, want valid=%v rejected=%v", recordIndex, record, want.valid, want.rejected)
		}
	}
}

func TestPeerCertificateStoreLogsExpiryWithoutTLSFile(t *testing.T) {
	var logs bytes.Buffer
	store := newPeerCertificateStore("smtp.example.test", slog.New(slog.NewJSONHandler(&logs, nil)))
	_, _, certPEM, keyPEM := writeTestPeerCertificate(t, "expiring.example.test", nil, time.Now().Add(10*24*time.Hour))
	if err := store.Set(certPEM, keyPEM); err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	var warning map[string]any
	for _, record := range peerCertificateLogRecords(t, logs.String()) {
		if record["msg"] == "TLS certificate expires soon" {
			warning = record
			break
		}
	}
	if warning == nil {
		t.Fatalf("expiry warning not logged: %s", logs.String())
	}
	if warning["subject_dn"] != "CN=expiring.example.test" || warning["source"] != "split local" {
		t.Fatalf("expiry warning fields = %#v", warning)
	}
	if _, ok := warning["tls_cert_file"]; ok {
		t.Fatalf("expiry warning has tls_cert_file: %#v", warning)
	}
}

func TestPeerCertificateStoreWarnsOnHostnameMismatch(t *testing.T) {
	var logs bytes.Buffer
	store := newPeerCertificateStore("smtp.example.test", slog.New(slog.NewJSONHandler(&logs, nil)))
	_, _, certPEM, keyPEM := writeTestPeerCertificate(t, "other.example.test", []string{"other.example.test"}, time.Now().Add(90*24*time.Hour))
	if err := store.Set(certPEM, keyPEM); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if _, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example.test"}); err != nil {
		t.Fatalf("GetCertificate() error = %v", err)
	}
	if !strings.Contains(logs.String(), "do not match hostname") || !strings.Contains(logs.String(), "other.example.test") {
		t.Fatalf("hostname mismatch was not reported: %s", logs.String())
	}
}

func TestPeerCertificateStoreSelectsReceivedCertificatesBySNI(t *testing.T) {
	store := newPeerCertificateStore("smtp.example.test", slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	for _, certificate := range []struct {
		commonName string
		dnsName    string
	}{
		{commonName: "smtp.example.test", dnsName: "smtp.example.test"},
		{commonName: "mail.other.test", dnsName: "mail.other.test"},
	} {
		_, _, certPEM, keyPEM := writeTestPeerCertificate(t, certificate.commonName, []string{certificate.dnsName}, time.Now().Add(90*24*time.Hour))
		if err := store.Set(certPEM, keyPEM); err != nil {
			t.Fatalf("Set(%q) error = %v", certificate.dnsName, err)
		}
	}

	for serverName, wantCommonName := range map[string]string{
		"smtp.example.test": "smtp.example.test",
		"mail.other.test":   "mail.other.test",
	} {
		if got := handshakeCommonName(t, store, serverName); got != wantCommonName {
			t.Errorf("TLS certificate for SNI %q has CN %q, want %q", serverName, got, wantCommonName)
		}
	}
}

func TestPeerCertificateStoreReplacesRenewedCertificate(t *testing.T) {
	store := newPeerCertificateStore("smtp.example.test", slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	_, _, oldCert, oldKey := writeTestPeerCertificate(t, "old certificate", []string{"smtp.example.test", "mail.example.test"}, time.Now().Add(90*24*time.Hour))
	_, _, newCert, newKey := writeTestPeerCertificate(t, "renewed certificate", []string{"MAIL.EXAMPLE.TEST", "SMTP.EXAMPLE.TEST"}, time.Now().Add(180*24*time.Hour))
	if err := store.Set(oldCert, oldKey); err != nil {
		t.Fatalf("Set(old) error = %v", err)
	}
	if err := store.Set(newCert, newKey); err != nil {
		t.Fatalf("Set(renewed) error = %v", err)
	}
	if len(store.received) != 1 {
		t.Fatalf("received certificates = %d, want renewal to replace the matching identity", len(store.received))
	}
	if got := handshakeCommonName(t, store, "smtp.example.test"); got != "renewed certificate" {
		t.Fatalf("served renewed certificate CN = %q", got)
	}
}

func TestPeerCertificateStoreRefreshDropsStaleCertificates(t *testing.T) {
	store := newPeerCertificateStore("current.example.test", slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	_, _, staleCert, staleKey := writeTestPeerCertificate(t, "stale certificate", []string{"stale.example.test"}, time.Now().Add(90*24*time.Hour))
	_, _, currentCert, currentKey := writeTestPeerCertificate(t, "current certificate", []string{"current.example.test"}, time.Now().Add(90*24*time.Hour))
	if err := store.Set(staleCert, staleKey); err != nil {
		t.Fatalf("Set(stale) error = %v", err)
	}
	if err := store.Set(currentCert, currentKey); err != nil {
		t.Fatalf("Set(current) error = %v", err)
	}

	store.BeginRefresh()
	_, _, replacementCert, replacementKey := writeTestPeerCertificate(t, "replacement certificate", []string{"current.example.test"}, time.Now().Add(180*24*time.Hour))
	if err := store.Set(replacementCert, replacementKey); err != nil {
		t.Fatalf("Set(replacement) error = %v", err)
	}
	if len(store.received) != 1 {
		t.Fatalf("received certificates after refresh = %d, want 1", len(store.received))
	}
	if got := handshakeCommonName(t, store, "stale.example.test"); got != "replacement certificate" {
		t.Fatalf("stale SNI selected CN = %q, want refreshed fallback certificate", got)
	}
}

func TestPeerCertificateStoreUsesSeedUntilReceivedCertificateArrives(t *testing.T) {
	seedCertFile, seedKeyFile, _, _ := writeTestPeerCertificate(t, "seeded certificate", []string{"seed.example.test"}, time.Now().Add(90*24*time.Hour))
	seed, err := tls.LoadX509KeyPair(seedCertFile, seedKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	store := newPeerCertificateStore("seed.example.test", slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	store.Seed([]tls.Certificate{seed})
	if got := handshakeCommonName(t, store, "seed.example.test"); got != "seeded certificate" {
		t.Fatalf("seeded certificate CN = %q", got)
	}

	_, _, receivedCert, receivedKey := writeTestPeerCertificate(t, "received certificate", []string{"received.example.test"}, time.Now().Add(90*24*time.Hour))
	if err := store.Set(receivedCert, receivedKey); err != nil {
		t.Fatalf("Set(received) error = %v", err)
	}
	if got := handshakeCommonName(t, store, "seed.example.test"); got != "received certificate" {
		t.Fatalf("certificate served after update = %q, want received set only", got)
	}
}

func handshakeCommonName(t *testing.T, store *peerCertificateStore, serverName string) string {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	server := tls.Server(serverConn, &tls.Config{GetCertificate: store.GetCertificate, MinVersion: tls.VersionTLS12})
	client := tls.Client(clientConn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	serverHandshake := make(chan error, 1)
	go func() { serverHandshake <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		_ = client.Close()
		_ = server.Close()
		t.Fatalf("TLS handshake for %q: %v", serverName, err)
	}
	if err := <-serverHandshake; err != nil {
		_ = client.Close()
		_ = server.Close()
		t.Fatalf("server TLS handshake for %q: %v", serverName, err)
	}
	commonName := client.ConnectionState().PeerCertificates[0].Subject.CommonName
	_ = client.Close()
	_ = server.Close()
	return commonName
}

func TestPeerCertificateStoreRejectsInvalidCertificatesAndKeepsCurrent(t *testing.T) {
	store := newPeerCertificateStore("", slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	_, _, currentCert, currentKey := writeTestPeerCertificate(t, "current.example.test", nil, time.Now().Add(90*24*time.Hour))
	if err := store.Set(currentCert, currentKey); err != nil {
		t.Fatalf("Set(current) error = %v", err)
	}

	_, _, otherCert, otherKey := writeTestPeerCertificate(t, "other.example.test", nil, time.Now().Add(90*24*time.Hour))
	_, _, expiredCert, expiredKey := writeTestPeerCertificate(t, "expired.example.test", nil, time.Now().Add(-30*time.Minute))
	tests := map[string]struct {
		cert, key []byte
		want      string
	}{
		"mismatched key": {cert: otherCert, key: currentKey, want: "invalid TLS certificate or private key"},
		"not PEM":        {cert: []byte("certificate"), key: otherKey, want: "invalid TLS certificate or private key"},
		"expired":        {cert: expiredCert, key: expiredKey, want: "expired"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			err := store.Set(test.cert, test.key)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Set() error = %v, want %q", err, test.want)
			}
			if got := servedCommonName(t, store); got != "current.example.test" {
				t.Fatalf("served certificate CN = %q after rejection, want current.example.test", got)
			}
		})
	}
}

func TestSendSplitTLSCertificateSendsConfiguredFiles(t *testing.T) {
	certFile, keyFile, certPEM, keyPEM := writeTestPeerCertificate(t, "smtp.example.test", nil, time.Now().Add(90*24*time.Hour))
	cfg := &config.Config{TLSCertFile: certFile, TLSKeyFile: keyFile, SplitConnect: "remote.example.test:1783"}
	var sentCert, sentKey []byte
	doneCalls := 0
	err := sendSplitTLSCertificate(cfg, func(cert, key []byte) error {
		sentCert, sentKey = cert, key
		return nil
	}, func() error {
		doneCalls++
		return nil
	}, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatalf("sendSplitTLSCertificate() error = %v", err)
	}
	if doneCalls != 1 {
		t.Fatalf("certificate set completion calls = %d, want 1", doneCalls)
	}
	if !bytes.Equal(sentCert, certPEM) || !bytes.Equal(sentKey, keyPEM) {
		t.Fatal("sendSplitTLSCertificate() did not send the configured certificate and key")
	}

	sendErr := errors.New("remote rejected certificate")
	completionErr := errors.New("remote rejected completion")
	err = sendSplitTLSCertificate(cfg, func([]byte, []byte) error { return sendErr }, func() error { return completionErr }, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	if !errors.Is(err, sendErr) || !errors.Is(err, completionErr) || !strings.Contains(err.Error(), "send certificate set completion") {
		t.Fatalf("sendSplitTLSCertificate() error = %v, want joined certificate and completion errors", err)
	}
}

func TestSendSplitTLSCertificateSkipsUnverifiedRemote(t *testing.T) {
	certFile, keyFile, _, _ := writeTestPeerCertificate(t, "smtp.example.test", nil, time.Now().Add(90*24*time.Hour))
	cfg := &config.Config{TLSCertFile: certFile, TLSKeyFile: keyFile, SplitConnect: "remote.example.test:1783", SplitInsecureSkipVerify: true}
	var logs bytes.Buffer
	err := sendSplitTLSCertificate(cfg, func([]byte, []byte) error {
		t.Fatal("private key sent to a remote whose certificate is not verified")
		return nil
	}, func() error {
		t.Fatal("certificate set completion sent to a remote whose certificate is not verified")
		return nil
	}, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("sendSplitTLSCertificate() error = %v", err)
	}
	if !strings.Contains(logs.String(), "split_insecure_skip_verify") {
		t.Fatalf("skipped certificate send was not explained: %s", logs.String())
	}
}

func TestSendSplitTLSCertificateDoesNotCompleteEmptySet(t *testing.T) {
	doneCalled := false
	err := sendSplitTLSCertificate(&config.Config{}, func([]byte, []byte) error {
		t.Fatal("send called without configured certificate pairs")
		return nil
	}, func() error {
		doneCalled = true
		return nil
	}, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatalf("sendSplitTLSCertificate() error = %v", err)
	}
	if doneCalled {
		t.Fatal("certificate set completion sent with no configured pairs")
	}
}

func TestSendSplitTLSCertificateReportsUnreadableFiles(t *testing.T) {
	cfg := &config.Config{TLSCertFile: "/missing/tls.crt", TLSKeyFile: "/missing/tls.key"}
	doneCalls := 0
	err := sendSplitTLSCertificate(cfg, func([]byte, []byte) error {
		t.Fatal("send called without a readable certificate")
		return nil
	}, func() error {
		doneCalls++
		return nil
	}, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	if err == nil || !strings.Contains(err.Error(), "tls_cert_file") {
		t.Fatalf("sendSplitTLSCertificate() error = %v, want tls_cert_file read error", err)
	}
	if doneCalls != 1 {
		t.Fatalf("certificate set completion calls = %d, want 1 after pair error", doneCalls)
	}
}

func TestSendSplitTLSCertificateContinuesAfterPairError(t *testing.T) {
	primaryCert, primaryKey, _, _ := writeTestPeerCertificate(t, "primary.example.test", nil, time.Now().Add(90*24*time.Hour))
	extraCert, extraKey, _, _ := writeTestPeerCertificate(t, "extra.example.test", nil, time.Now().Add(90*24*time.Hour))
	cfg := &config.Config{
		TLSCertFile: primaryCert,
		TLSKeyFile:  primaryKey,
		ServerCerts: []config.TLSCertificate{
			{Cert: "/missing/extra.crt", Key: "/missing/extra.key"},
			{Cert: extraCert, Key: extraKey},
		},
	}
	sendErr := errors.New("remote rejected certificate")
	sent := 0
	doneCalls := 0
	err := sendSplitTLSCertificate(cfg, func([]byte, []byte) error {
		sent++
		if sent == 2 {
			return sendErr
		}
		return nil
	}, func() error {
		doneCalls++
		return nil
	}, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	if sent != 2 {
		t.Fatalf("sent certificate pairs = %d, want primary and later extra pair despite intermediate read error", sent)
	}
	if doneCalls != 1 {
		t.Fatalf("certificate set completion calls = %d, want 1 after pair error", doneCalls)
	}
	if !errors.Is(err, sendErr) || err == nil || !strings.Contains(err.Error(), "server_certs[0] cert") {
		t.Fatalf("sendSplitTLSCertificate() error = %v, want joined read and send errors", err)
	}
}
