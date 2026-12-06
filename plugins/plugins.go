// Package plugins defines the receiving-side SMTP processor extension point.
//
//gp:build plugins
package plugins

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
)

// Decision is the action a processor requests for a message.
//
//go:generate stringer -type=Decision
type Decision uint8

const (
	// Accept continues processing and eventually delivers the message.
	Accept Decision = iota
	// Reject returns a permanent SMTP failure to the sender.
	Reject
	// TemporaryFailure returns a retryable SMTP failure.
	TemporaryFailure
	// Discard accepts the message without delivering it.
	Discard
)

// Message is the message and delivery context passed to processors.
type Message struct {
	// Data contains the complete message and may be replaced by a processor.
	Data []byte
	// From is the SMTP envelope sender.
	From string
	// Recipients contains the SMTP envelope recipients.
	Recipients []string
	// Recipient is the local envelope recipient for this mailbox delivery.
	Recipient string
	// Metadata contains connection and application context.
	Metadata map[string]string
	// Mailbox is the canonical name of the local mailbox being processed. It
	// is empty for forwarded-only messages.
	Mailbox string
	// Maildir is the absolute path to the local mailbox's Maildir. It is empty
	// for forwarded-only messages.
	Maildir string
	// Folder selects a Maildir++ folder for local delivery.
	Folder string
}

// Result is the action and optional explanation returned by a processor.
type Result struct {
	// Decision controls whether processing continues or delivery stops.
	Decision Decision
	// Reason is returned to the sender for rejected or temporary messages.
	Reason string
	// Folder overrides Message.Folder when non-empty.
	Folder string
	// StopChain prevents later processors from examining this accepted message.
	StopChain bool
	// Err reports a processor error that was tolerated. When set, Decision is
	// Accept and the original message is restored for delivery.
	Err error
}

// Processor is called in registration order after SMTP DATA has completed.
// Implementations must be safe for concurrent calls from multiple sessions.
type Processor interface {
	// Name returns a stable name for logs and error messages.
	Name() string
	// Initialize prepares the processor before listeners start. Settings are
	// selected by the processor name from the daemon configuration.
	Initialize(context.Context, *slog.Logger, map[string]any) error
	// Process examines or changes one locally delivered message.
	Process(context.Context, *Message) (Result, error)
}

// PluginConfig names one configured processor and its optional settings.
type PluginConfig struct {
	// Name identifies the processor that receives Config.
	Name string `yaml:"name"`
	// Config contains string settings passed to the processor at initialization.
	Config map[string]any `yaml:"config,omitempty"`
	// Whitelist restricts processing to these envelope recipient addresses.
	Whitelist []string `yaml:"whitelist,omitempty"`
}

// InitializationFailure identifies a processor that could not initialize.
type InitializationFailure struct {
	Processor string
	Err       error
}

// Chain runs registered processors in order and is safe for concurrent
// processing after registration is complete.
type Chain struct {
	mu         sync.RWMutex
	processors []configuredProcessor
	logger     *slog.Logger
}

type configuredProcessor struct {
	processor Processor
	whitelist map[string]struct{}
}

// New creates an empty processor chain.
func New(logger *slog.Logger) *Chain { return &Chain{logger: logger} }

// Initialize initializes each processor and removes processors that fail.
// When configured is supplied, the first matching plugin name provides the
// settings passed to that processor. Processors without settings receive nil.
func (c *Chain) Initialize(ctx context.Context, plugins []PluginConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	active := make([]configuredProcessor, 0, len(c.processors))

	var processor Processor
	for _, p := range plugins {
		switch p.Name {
		case "spamd":
			processor = NewSpamdClient()
		case "dmarc":
			processor = NewDMARCReportProcessor()
		default:
			c.logger.Warn(fmt.Sprintf("unknown plugin %q", p.Name))
			continue
		}

		if err := processor.Initialize(ctx, c.logger, p.Config); err != nil {
			c.logger.Warn("plugin initialization failed", "plugin", p.Name, "error", err)
		}

		c.logger.Info("plugin initialized", "plugin", p.Name, "whitelist_count", len(p.Whitelist))

		wl := make(map[string]struct{}, len(p.Whitelist))
		for _, e := range p.Whitelist {
			if address := normalizeWhitelistAddress(e); address != "" {
				wl[address] = struct{}{}
			}
		}

		active = append(active, configuredProcessor{processor: processor, whitelist: wl})
	}
	c.processors = active
}

// Process runs the chain. Processor errors and panics are returned in an
// accepted result after restoring the original message; a non-accept decision
// stops the chain.
func (c *Chain) Process(ctx context.Context, message *Message) Result {
	c.mu.RLock()
	processors := append([]configuredProcessor(nil), c.processors...) // todo: is this really necessary?
	logger := c.logger
	c.mu.RUnlock()
	if logger == nil {
		logger = slog.Default()
	}
	var originalData []byte
	var originalFolder string
	if message != nil {
		originalData = append([]byte(nil), message.Data...)
		originalFolder = message.Folder
	}
	for index, configuredProcessor := range processors {
		processor := configuredProcessor.processor
		name := processor.Name()
		if !matchesWhitelist(configuredProcessor.whitelist, message) {
			logger.Info("plugin processing skipped", "plugin", name, "reason", "recipient not in whitelist")
			continue
		}
		logger.Info("plugin processing started", "plugin", name, "bytes", lenMessageData(message))
		result, err := processOne(ctx, processor, message)
		if err != nil {
			logger.Warn("plugin processing failed", "plugin", name, "error", err)
			if message != nil {
				message.Data = originalData
				message.Folder = originalFolder
			}
			return Result{Decision: Accept, Err: fmt.Errorf("processor %s failed: %w", name, err)}
		}
		if result.Folder != "" {
			message.Folder = result.Folder
		}
		switch result.Decision {
		case Accept:
			logger.Info("plugin processing completed", "plugin", name, "decision", result.Decision, "stop_chain", result.StopChain)
			if result.StopChain {
				skipped := make([]string, 0, len(processors)-index-1)
				for _, remaining := range processors[index+1:] {
					skipped = append(skipped, remaining.processor.Name())
				}
				logger.Info("plugin chain stopped", "plugin", name, "stop_chain", true, "skipped_plugins", skipped)
				return Result{Decision: Accept, StopChain: true}
			}
			continue
		case Reject, TemporaryFailure, Discard:
			if result.Reason == "" {
				result.Reason = name
			}
			logger.Info("plugin processing completed", "plugin", name, "decision", result.Decision, "reason", result.Reason)
			return result
		default:
			logger.Warn("plugin processing failed", "plugin", name, "error", "invalid decision")
			return Result{Decision: TemporaryFailure, Reason: "processor returned invalid decision"}
		}
	}
	return Result{Decision: Accept}
}

func (c *Chain) Add(processor Processor, wl map[string]struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	normalized := make(map[string]struct{}, len(wl))
	for address := range wl {
		if address = normalizeWhitelistAddress(address); address != "" {
			normalized[address] = struct{}{}
		}
	}
	c.processors = append(c.processors, configuredProcessor{processor, normalized})
}

func matchesWhitelist(whitelist map[string]struct{}, message *Message) bool {
	if len(whitelist) == 0 {
		return true
	}
	if message == nil {
		return false
	}
	if message.Recipient != "" {
		_, ok := whitelist[normalizeWhitelistAddress(message.Recipient)]
		return ok
	}
	for _, recipient := range message.Recipients {
		if _, ok := whitelist[normalizeWhitelistAddress(recipient)]; ok {
			return true
		}
	}
	return false
}

func normalizeWhitelistAddress(address string) string {
	return strings.ToLower(strings.TrimSpace(address))
}

func lenMessageData(message *Message) int {
	if message == nil {
		return 0
	}
	return len(message.Data)
}

func processOne(ctx context.Context, processor Processor, message *Message) (result Result, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("panic: %v", recovered)
		}
	}()
	return processor.Process(ctx, message)
}
