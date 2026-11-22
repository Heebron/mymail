package dkim

import (
	"strings"
	"testing"
)

func newTestDomainSigner(t *testing.T, domain, selector string) *Signer {
	t.Helper()
	_, privateKey, publicKey := generateTestRSAKey(t)
	signer, err := NewSigner(domain, selector, privateKey, publicKey)
	if err != nil {
		t.Fatalf("NewSigner(%q): %v", domain, err)
	}
	return signer
}

func TestDomainSignerSelectsExactDomainAndNormalizesFrom(t *testing.T) {
	fallback := newTestDomainSigner(t, "thepratts.us", "us")
	domainSigner := newTestDomainSigner(t, "thepratts.com", "com")
	selector, err := NewDomainSigner(fallback, domainSigner)
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("From: =?UTF-8?Q?Alice?= <alice@THEPRATTS.COM>\r\nTo: bob@example.test\r\nSubject: Test\r\n\r\nBody\r\n")
	signed, err := selector.Sign(msg)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if !strings.Contains(string(signed), "d=thepratts.com; s=com;") {
		t.Fatalf("signature did not use configured domain and selector: %s", signed)
	}
	if err := Verify(signed, domainSigner.PublicKey()); err != nil {
		t.Fatalf("Verify() with selected domain key: %v", err)
	}
	if err := Verify(signed, fallback.PublicKey()); err == nil {
		t.Fatal("Verify() unexpectedly accepted the fallback key")
	}
}

func TestDomainSignerUsesParentDomain(t *testing.T) {
	parent := newTestDomainSigner(t, "thepratts.com", "parent")
	selector, err := NewDomainSigner(nil, parent)
	if err != nil {
		t.Fatal(err)
	}

	signed, err := selector.Sign([]byte("From: alice@mail.thepratts.com\r\nSubject: Test\r\n\r\nBody\r\n"))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if !strings.Contains(string(signed), "d=thepratts.com; s=parent;") {
		t.Fatalf("signature did not use parent domain: %s", signed)
	}
	if err := Verify(signed, parent.PublicKey()); err != nil {
		t.Fatalf("Verify() with parent domain key: %v", err)
	}
}

func TestDomainSignerFallsBackForUnknownDomain(t *testing.T) {
	fallback := newTestDomainSigner(t, "thepratts.us", "default")
	other := newTestDomainSigner(t, "thepratts.com", "com")
	selector, err := NewDomainSigner(fallback, other)
	if err != nil {
		t.Fatal(err)
	}

	signed, err := selector.Sign([]byte("From: alice@example.test\r\nSubject: Test\r\n\r\nBody\r\n"))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if !strings.Contains(string(signed), "d=thepratts.us; s=default;") {
		t.Fatalf("signature did not use fallback signer: %s", signed)
	}
	if err := Verify(signed, fallback.PublicKey()); err != nil {
		t.Fatalf("Verify() with fallback key: %v", err)
	}
}

func TestDomainSignerErrorsWithoutFallback(t *testing.T) {
	selector, err := NewDomainSigner(nil, newTestDomainSigner(t, "thepratts.com", "com"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := selector.Sign([]byte("From: alice@example.test\r\nSubject: Test\r\n\r\nBody\r\n")); err == nil {
		t.Fatal("Sign() without matching signer returned nil error")
	}
	if _, err := selector.Sign([]byte("Subject: Missing From\r\n\r\nBody\r\n")); err == nil {
		t.Fatal("Sign() without From header returned nil error")
	}
}

func TestNewDomainSignerRejectsEmptyAndDuplicateDomains(t *testing.T) {
	if _, err := NewDomainSigner(nil); err == nil {
		t.Fatal("NewDomainSigner() with no signers returned nil error")
	}

	first := newTestDomainSigner(t, "thepratts.com", "one")
	duplicate := newTestDomainSigner(t, "THEPRATTS.COM.", "two")
	if _, err := NewDomainSigner(first, duplicate); err == nil {
		t.Fatal("NewDomainSigner() with duplicate domains returned nil error")
	}
}
