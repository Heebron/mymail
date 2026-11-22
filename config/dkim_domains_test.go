package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validDKIMTestConfig(t *testing.T) Config {
	t.Helper()
	cfg := Defaults()
	cfg.Hostname = "mail.example.test"
	cfg.TLSCertFile = "tls.crt"
	cfg.TLSKeyFile = "tls.key"
	cfg.MaildirRoot = t.TempDir()
	cfg.Users = map[string]User{"alice@example.test": {Password: "secret"}}
	return cfg
}

func TestLoadYAMLDKIMDomainsWithKeyFileAliases(t *testing.T) {
	privateKey, publicKey := generateTestRSAKey(t)
	keyDir := t.TempDir()
	privatePath := filepath.Join(keyDir, "domain.key")
	publicPath := filepath.Join(keyDir, "domain.pub")
	if err := os.WriteFile(privatePath, []byte(privateKey), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, []byte(publicKey), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYMAIL_DKIM_DOMAIN_PRIVATE", privatePath)
	t.Setenv("MYMAIL_DKIM_DOMAIN_PUBLIC", publicPath)

	path := filepath.Join(t.TempDir(), "config.yaml")
	contents := []byte(fmt.Sprintf(`smtp_listen: 127.0.0.1:2525
imap_listen: 127.0.0.1:1143
tls_cert_file: tls.crt
tls_key_file: tls.key
maildir_root: %s/mail
hostname: mail.example.test
dkim_domains:
  - domain: example.com
    private_key_file: ${MYMAIL_DKIM_DOMAIN_PRIVATE}
    public_key_file: ${MYMAIL_DKIM_DOMAIN_PUBLIC}
    selector: com1
users:
  alice@example.test:
    password: secret
`, t.TempDir()))
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.HasDKIM() {
		t.Fatal("HasDKIM() = false with only dkim_domains configured")
	}
	if len(cfg.DKIMDomains) != 1 {
		t.Fatalf("len(DKIMDomains) = %d, want 1", len(cfg.DKIMDomains))
	}
	entry := cfg.DKIMDomains[0]
	if entry.Domain != "example.com" || entry.Selector != "com1" {
		t.Errorf("DKIM domain entry = %#v, want example.com/com1", entry)
	}
	if entry.PrivateKey != privatePath || entry.PublicKey != publicPath {
		t.Errorf("expanded key paths = %q and %q, want %q and %q", entry.PrivateKey, entry.PublicKey, privatePath, publicPath)
	}
}

func TestValidateDKIMDomains(t *testing.T) {
	privateKey, publicKey := generateTestRSAKey(t)
	otherPrivateKey, otherPublicKey := generateTestRSAKey(t)
	validEntry := DKIMConfig{Domain: "example.com", PrivateKey: privateKey, PublicKey: publicKey, Selector: "com1"}

	tests := []struct {
		name    string
		setup   func(*Config)
		wantErr string
	}{
		{
			name: "empty entry",
			setup: func(cfg *Config) {
				cfg.DKIMDomains = []DKIMConfig{validEntry, {}}
			},
			wantErr: "dkim_domains[1] is empty",
		},
		{
			name: "incomplete entry",
			setup: func(cfg *Config) {
				cfg.DKIMDomains = []DKIMConfig{{Domain: "example.com", Selector: "com1"}}
			},
			wantErr: "dkim_domains[0] domain, private_key, public_key, and selector must be configured together",
		},
		{
			name: "mismatched keys",
			setup: func(cfg *Config) {
				cfg.DKIMDomains = []DKIMConfig{{Domain: "example.com", PrivateKey: privateKey, PublicKey: otherPublicKey, Selector: "com1"}}
			},
			wantErr: "dkim_domains[0] key pair",
		},
		{
			name: "duplicate entries",
			setup: func(cfg *Config) {
				second := validEntry
				second.Domain = "EXAMPLE.COM."
				second.PrivateKey = otherPrivateKey
				second.PublicKey = otherPublicKey
				second.Selector = "com2"
				cfg.DKIMDomains = []DKIMConfig{validEntry, second}
			},
			wantErr: "duplicates another DKIM signing domain",
		},
		{
			name: "duplicate default domain",
			setup: func(cfg *Config) {
				cfg.DKIM = validEntry
				cfg.DKIM.Domain = "EXAMPLE.COM."
				cfg.DKIMDomains = []DKIMConfig{validEntry}
			},
			wantErr: "duplicates another DKIM signing domain",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := validDKIMTestConfig(t)
			test.setup(&cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("Validate() error = %v, want %q", err, test.wantErr)
			}
		})
	}
}

func TestValidateRejectsDKIMDomainsOnRemoteRole(t *testing.T) {
	remote := Config{
		SMTPListen:       "0.0.0.0:587",
		SMTPTLSListen:    "0.0.0.0:465",
		Hostname:         "smtp.remote.example.test",
		SplitMode:        "on",
		SplitListen:      "0.0.0.0:1783",
		SplitCACertFile:  "split-ca.crt",
		SplitTLSCertFile: "split-server.crt",
		SplitTLSKeyFile:  "split-server.key",
		DKIMDomains:      []DKIMConfig{{Domain: "example.com"}},
	}
	if err := remote.Validate(); err == nil || !strings.Contains(err.Error(), "remote role should not configure dkim") {
		t.Fatalf("Validate() error = %v, want remote-role DKIM error", err)
	}
}
