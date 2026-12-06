package plugins

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestInitializeWhitelistCaseInsensitive(t *testing.T) {
	var logs bytes.Buffer
	chain := New(slog.New(slog.NewTextHandler(&logs, nil)))
	chain.Initialize(context.Background(), []PluginConfig{{
		Name:      "dmarc",
		Whitelist: []string{" Ken@Example.TEST "},
	}})

	tests := []struct {
		recipient string
		wantRun   bool
	}{
		{recipient: "ken@example.test", wantRun: true},
		{recipient: "KEN@EXAMPLE.test", wantRun: true},
		{recipient: "bob@example.test", wantRun: false},
	}
	for _, test := range tests {
		t.Run(test.recipient, func(t *testing.T) {
			logs.Reset()
			chain.Process(context.Background(), &Message{
				Recipient: test.recipient,
				Data:      []byte("Subject: test\r\n\r\nbody"),
			})
			gotRun := strings.Contains(logs.String(), "plugin processing started")
			if gotRun != test.wantRun {
				t.Errorf("plugin processing started = %t, want %t; logs: %s", gotRun, test.wantRun, logs.String())
			}
		})
	}
}

func TestAddWhitelistCaseInsensitive(t *testing.T) {
	processor := &whitelistTestProcessor{}
	chain := New(nil)
	chain.Add(processor, map[string]struct{}{"Ken@Example.TEST": {}})

	chain.Process(context.Background(), &Message{Recipient: "ken@example.test"})
	if processor.calls != 1 {
		t.Fatalf("processor calls = %d, want 1 for Recipient", processor.calls)
	}

	chain.Process(context.Background(), &Message{Recipients: []string{"bob@example.test", "KEN@EXAMPLE.test"}})
	if processor.calls != 2 {
		t.Fatalf("processor calls = %d, want 2 for case-insensitive Recipients fallback", processor.calls)
	}
}

func TestEmptyWhitelistProcessesEveryone(t *testing.T) {
	for _, whitelist := range []map[string]struct{}{nil, {}} {
		processor := &whitelistTestProcessor{}
		chain := New(nil)
		chain.Add(processor, whitelist)

		chain.Process(context.Background(), &Message{Recipient: "anyone@example.test"})
		if processor.calls != 1 {
			t.Errorf("processor calls = %d for whitelist %#v, want 1", processor.calls, whitelist)
		}
	}
}

type whitelistTestProcessor struct {
	calls int
}

func (*whitelistTestProcessor) Name() string { return "whitelist-test" }

func (*whitelistTestProcessor) Initialize(context.Context, *slog.Logger, map[string]any) error {
	return nil
}

func (p *whitelistTestProcessor) Process(context.Context, *Message) (Result, error) {
	p.calls++
	return Result{Decision: Accept}, nil
}
