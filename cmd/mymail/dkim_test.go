package main

import (
	"log/slog"
	"strings"
	"testing"

	"mymail/config"
	"mymail/dkim"
)

func newTestDKIMConfig(t *testing.T, domain, selector string) config.DKIMConfig {
	t.Helper()
	privateKey, err := dkim.GenerateKeyPair(1024)
	if err != nil {
		t.Fatalf("GenerateKeyPair(): %v", err)
	}
	publicKey, err := dkim.PEMEncodePublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatalf("PEMEncodePublicKey(): %v", err)
	}
	return config.DKIMConfig{
		Domain:     domain,
		Selector:   selector,
		PrivateKey: dkim.PEMEncodePrivateKey(privateKey),
		PublicKey:  publicKey,
	}
}

func TestNewDKIMSignerSelectsDomainAndFallbackKeys(t *testing.T) {
	defaultConfig := newTestDKIMConfig(t, "thepratts.us", "us1")
	domainConfig := newTestDKIMConfig(t, "thepratts.com", "com1")
	sign, err := newDKIMSigner(&config.Config{
		DKIM:        defaultConfig,
		DKIMDomains: []config.DKIMConfig{domainConfig},
	}, slog.Default())
	if err != nil {
		t.Fatalf("newDKIMSigner(): %v", err)
	}
	if sign == nil {
		t.Fatal("newDKIMSigner() returned nil signer")
	}

	tests := []struct {
		name         string
		from         string
		domain       string
		selector     string
		publicKeyPEM string
	}{
		{name: "configured domain", from: "alice@thepratts.com", domain: "thepratts.com", selector: "com1", publicKeyPEM: domainConfig.PublicKey},
		{name: "default fallback", from: "alice@thepratts.us", domain: "thepratts.us", selector: "us1", publicKeyPEM: defaultConfig.PublicKey},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			msg := []byte("From: " + test.from + "\r\nSubject: Test\r\n\r\nBody\r\n")
			signed, err := sign(msg)
			if err != nil {
				t.Fatalf("sign(): %v", err)
			}
			if !strings.Contains(string(signed), "d="+test.domain+"; s="+test.selector+";") {
				t.Fatalf("signature did not use %s/%s: %s", test.domain, test.selector, signed)
			}
			publicKey, err := dkim.LoadPublicKey(test.publicKeyPEM)
			if err != nil {
				t.Fatalf("LoadPublicKey(): %v", err)
			}
			if err := dkim.Verify(signed, publicKey); err != nil {
				t.Fatalf("Verify() with selected key: %v", err)
			}
		})
	}
}

func TestNewDKIMSignerReturnsNilWhenUnconfigured(t *testing.T) {
	sign, err := newDKIMSigner(&config.Config{}, slog.Default())
	if err != nil {
		t.Fatalf("newDKIMSigner(): %v", err)
	}
	if sign != nil {
		t.Fatal("newDKIMSigner() returned a signer without DKIM configuration")
	}
}
