package config

import (
	"strings"
	"testing"
)

func TestEmailLookupsIgnoreCase(t *testing.T) {
	cfg := Config{
		Hostname: "mail.example.test",
		Users: map[string]User{
			"Alice@Example.Test": {Password: "secret", Aliases: []string{"Ally@Example.Test"}},
			"Bob":                {Password: "secret", Mailbox: "bob"},
		},
	}
	tests := []struct {
		name    string
		address string
		want    string
		ok      bool
	}{
		{name: "primary lowercase", address: "alice@example.test", want: "alice@example.test", ok: true},
		{name: "primary uppercase", address: "ALICE@EXAMPLE.TEST", want: "alice@example.test", ok: true},
		{name: "primary mixed case with whitespace", address: " aLiCe@example.TEST ", want: "alice@example.test", ok: true},
		{name: "alias", address: "ally@EXAMPLE.test", want: "alice@example.test", ok: true},
		{name: "spam-prefixed alias", address: "SPAM-Ally@example.test", want: "alice@example.test", ok: true},
		{name: "ham-prefixed primary", address: "Ham-ALICE@example.test", want: "alice@example.test", ok: true},
		{name: "bare username", address: "BOB", want: "bob", ok: true},
		{name: "spam-prefixed bare username", address: "spam-bOb", want: "bob", ok: true},
		{name: "unknown", address: "NOBODY@example.test"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := cfg.Resolve(test.address)
			if got != test.want || ok != test.ok {
				t.Fatalf("Resolve(%q) = %q, %t; want %q, %t", test.address, got, ok, test.want, test.ok)
			}
		})
	}

	for _, username := range []string{"alice@example.test", "ALICE@EXAMPLE.TEST", " Alice@example.Test ", "bob", "BOB"} {
		if !cfg.Authenticate(username, "secret") {
			t.Errorf("Authenticate(%q) = false, want true", username)
		}
	}
	if cfg.Authenticate("ALLY@example.test", "secret") {
		t.Error("Authenticate(alias) = true, want false")
	}
}

func TestValidateComparesEmailAddressesIgnoringCase(t *testing.T) {
	newConfig := func(t *testing.T, users map[string]User) Config {
		t.Helper()
		cfg := Defaults()
		cfg.Hostname = "mail.example.test"
		cfg.TLSCertFile = "tls.crt"
		cfg.TLSKeyFile = "tls.key"
		cfg.MaildirRoot = t.TempDir()
		cfg.Users = users
		return cfg
	}

	t.Run("alias conflicts with user differing only by case", func(t *testing.T) {
		cfg := newConfig(t, map[string]User{
			"alice@example.test": {Password: "secret"},
			"bob@example.test":   {Password: "secret", Aliases: []string{"ALICE@Example.Test"}},
		})
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "conflicts with user") {
			t.Fatalf("Validate() error = %v, want alias/user conflict", err)
		}
	})

	t.Run("alias assigned to two users differing only by case", func(t *testing.T) {
		cfg := newConfig(t, map[string]User{
			"alice@example.test": {Password: "secret", Aliases: []string{"Shared@example.test"}},
			"bob@example.test":   {Password: "secret", Aliases: []string{"shared@EXAMPLE.test"}},
		})
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "assigned to both") {
			t.Fatalf("Validate() error = %v, want duplicate alias error", err)
		}
	})

	t.Run("plugin whitelist accepts mixed-case configured addresses", func(t *testing.T) {
		cfg := newConfig(t, map[string]User{
			"alice@example.test": {Password: "secret", Aliases: []string{"ally@example.test"}},
		})
		cfg.Plugins = []PluginConfig{{
			Name:      "case-test",
			Whitelist: []string{"ALICE@Example.Test", "Spam-ALLY@example.TEST"},
		}}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() = %v, want mixed-case whitelist addresses accepted", err)
		}
	})
}
