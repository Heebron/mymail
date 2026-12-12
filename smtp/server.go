// Package smtp implements the receiving SMTP service.
package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand"
	"mime"
	"net"
	"net/mail"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mymail/auth"
	"mymail/maildir"
	"mymail/plugins"
)

// maxMessageBytes is the maximum size of a single SMTP DATA payload: 50 MiB.
const maxMessageBytes = 50 << 20

const maxSMTPLineBytes = 16 << 10

var errLineTooLong = errors.New("line too long")
var errDKIMSigning = errors.New("DKIM signing failed")
var smtp5xxPattern = regexp.MustCompile(`(?i)\bSMTP\s+5\d\d\b`)
var smtpCodePattern = regexp.MustCompile(`(?i)\bSMTP\s+([245]\d\d)\b`)
var enhancedStatusPattern = regexp.MustCompile(`\b([245]\.\d{1,3}\.\d{1,3})\b`)

// Resolver maps a local recipient address to a mailbox name.
type Resolver func(address string) (mailbox string, ok bool)

// DomainResolver reports whether a domain is configured for local delivery.
type DomainResolver func(domain string) bool

// MXLookup resolves the MX records used for forwarding external recipients.
type MXLookup func(context.Context, string) ([]*net.MX, error)

// IPLookup resolves a domain's A and AAAA records.
type IPLookup func(context.Context, string) ([]net.IPAddr, error)

// SMTPDialer opens a connection to an external SMTP server.
type SMTPDialer func(context.Context, string) (net.Conn, error)

// Authenticator verifies SMTP credentials.
type Authenticator func(username, password string) bool

// SplitForwarder sends a message to a peer split server. When non-nil, the
// SMTP server uses this instead of direct MX relay for non-local recipients
// (local role) or for local-mailbox recipients (remote role).
// The fallback argument is a function that performs the default MX-based
// relay; the SplitForwarder may call it when the split link is unavailable.
type SplitForwarder func(ctx context.Context, from, recipient string, data []byte, fallback func(ctx context.Context, from, recipient string, data []byte) error) error

// Server receives SMTP messages, delivers local mail, and forwards external
// recipients after authentication.
type Server struct {
	// Addr is the TCP address to listen on.
	Addr string
	// TLSConfig enables implicit TLS when non-nil.
	TLSConfig *tls.Config
	// StartTLSConfig enables STARTTLS when non-nil.
	StartTLSConfig *tls.Config
	// TLSAvailable, when non-nil, reports whether a certificate is currently
	// loaded. STARTTLS is neither advertised nor accepted while it returns false.
	TLSAvailable func() bool
	// RequireSTARTTLS blocks authentication and MAIL until TLS is active.
	RequireSTARTTLS bool
	// RequireTLSForAuth blocks authentication until TLS is active, while still
	// allowing unauthenticated inbound SMTP delivery.
	RequireTLSForAuth bool
	// Hostname is the name used in SMTP greetings and EHLO responses.
	Hostname string
	// Store receives locally delivered messages.
	Store *maildir.Store
	// Processors handles locally delivered messages before storage.
	Processors *plugins.Chain
	// Resolve maps local recipients to mailbox names.
	Resolve Resolver
	// LocalDomain identifies domains that must not be forwarded.
	LocalDomain DomainResolver
	// LookupMX resolves external recipient domains. The system resolver is used
	// when it is nil.
	LookupMX MXLookup
	// LookupIP resolves a domain when its MX lookup reports no records. The
	// system resolver is used when it is nil.
	LookupIP IPLookup
	// DialSMTP connects to an external MX host. A 30-second dialer is used when
	// it is nil.
	DialSMTP SMTPDialer
	// RelayNetwork selects the address family for outbound MX connections.
	// It defaults to "tcp" when empty.
	RelayNetwork string
	// DKIMSigner signs outgoing email messages before forwarding when non-nil.
	DKIMSigner func(msg []byte) ([]byte, error)
	// Authenticate verifies SMTP login credentials.
	Authenticate Authenticator
	// AuthenticateContext verifies SMTP credentials with the active server context.
	// When set, it takes precedence over Authenticate.
	AuthenticateContext func(ctx context.Context, username, password string) (bool, error)
	// SenderAllowed reports whether an authenticated user may use an address
	// in MAIL FROM or a message's From header. When nil, sender ownership is not
	// checked.
	SenderAllowed func(ctx context.Context, username, address string) (bool, error)
	// AuthLimiter applies shared authentication throttling when non-nil.
	AuthLimiter *auth.Limiter
	// Logger receives structured service logs. The default logger is used when
	// it is nil.
	Logger *slog.Logger
	// OnReady is called after the listener starts accepting connections.
	OnReady func()
	// SplitForward, when non-nil, replaces the default MX-based forwarding.
	// It is used in split mode to send mail over the TLS link to the peer.
	SplitForward SplitForwarder
	// RecipientsUnavailable reports whether local recipient information is
	// temporarily unavailable. Unauthenticated RCPT commands are deferred while
	// it returns true.
	RecipientsUnavailable func() bool
	// activeMu guards active and activeWG.
	activeMu sync.Mutex
	// active is the set of live connections.
	active map[net.Conn]struct{}
	// activeWG is waited on during shutdown so handlers finish before the
	// server returns.
	activeWG sync.WaitGroup
}

// ListenAndServe listens until ctx is canceled or the listener fails. Active
// connections are closed during shutdown before the method returns.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if s.Resolve == nil {
		return errors.New("smtp server requires a recipient resolver")
	}
	if s.Store == nil && s.SplitForward == nil {
		return errors.New("smtp server requires a store or SplitForward")
	}
	if s.Hostname == "" {
		s.Hostname = "localhost"
	}
	if s.Logger == nil {
		s.Logger = slog.Default()
	}
	var listener net.Listener
	var err error
	if s.TLSConfig != nil {
		listener, err = tls.Listen("tcp", s.Addr, s.TLSConfig)
	} else {
		listener, err = net.Listen("tcp", s.Addr)
	}
	if err != nil {
		return fmt.Errorf("listen SMTP on %s: %w", s.Addr, err)
	}
	s.Logger.Info("SMTP server listening", "address", listener.Addr().String(), "tls", s.TLSConfig != nil)
	if s.OnReady != nil {
		s.OnReady()
	}
	defer func() {
		_ = listener.Close()
		s.Logger.Info("SMTP listener stopped", "address", listener.Addr().String())
		closed := s.closeActiveConnections()
		s.Logger.Info("SMTP active connections closed", "address", listener.Addr().String(), "count", closed)
		s.activeWG.Wait()
		s.Logger.Info("SMTP server stopped", "address", listener.Addr().String())
	}()
	go func() {
		<-ctx.Done()
		s.Logger.Info("SMTP shutdown requested", "address", listener.Addr().String())
		_ = listener.Close()
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var temporary interface{ Temporary() bool }
			if errors.As(err, &temporary) && temporary.Temporary() {
				s.Logger.Warn("temporary SMTP accept error", "error", err)
				continue
			}
			return err
		}
		s.trackConnection(conn)
		go func() {
			defer s.untrackConnection(conn)
			s.handle(ctx, conn)
		}()
	}
}

// trackConnection registers conn as active so shutdown can close it and wait
// for its handler to finish.
func (s *Server) trackConnection(conn net.Conn) {
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.active == nil {
		s.active = make(map[net.Conn]struct{})
	}
	s.active[conn] = struct{}{}
	s.activeWG.Add(1)
}

// untrackConnection removes conn from the active connection set.
func (s *Server) untrackConnection(conn net.Conn) {
	s.activeMu.Lock()
	delete(s.active, conn)
	s.activeMu.Unlock()
	s.activeWG.Done()
}

// closeActiveConnections closes every active connection and returns the
// number of connections closed.
func (s *Server) closeActiveConnections() int {
	s.activeMu.Lock()
	connections := make([]net.Conn, 0, len(s.active))
	for conn := range s.active {
		connections = append(connections, conn)
	}
	s.activeMu.Unlock()
	for _, conn := range connections {
		_ = conn.Close()
	}
	return len(connections)
}

// logger returns the server's logger, falling back to the default logger.
func (s *Server) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// startTLSConfig returns the STARTTLS configuration, or nil when TLS is not
// currently available.
func (s *Server) startTLSConfig() *tls.Config {
	if s.TLSAvailable != nil && !s.TLSAvailable() {
		return nil
	}
	return s.StartTLSConfig
}

// messageSubject returns the message's decoded Subject header, or an empty
// string when the message has no parseable Subject.
func messageSubject(data []byte) string {
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return ""
	}
	subject := message.Header.Get("Subject")
	if subject == "" {
		return ""
	}
	decoded, err := (&mime.WordDecoder{}).DecodeHeader(subject)
	if err != nil {
		return subject
	}
	return decoded
}

// MessageID returns the message's Message-ID header, or an empty string when
// the message has no parseable headers or Message-ID.
func MessageID(data []byte) string {
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(message.Header.Get("Message-ID"))
}

// transaction holds the state of the in-progress SMTP conversation on a
// connection: the envelope sender, the accepted recipients, and how each
// accepted recipient is routed.
type transaction struct {
	// started reports whether MAIL FROM has been received.
	started bool
	// from is the envelope sender.
	from string
	// recipients is every accepted RCPT TO address.
	recipients []string
	// mailboxes holds the mailbox for each locally delivered recipient, in
	// the same order as localRecipients.
	mailboxes []string
	// localRecipients holds the RCPT TO addresses delivered locally, in the
	// same order as mailboxes.
	localRecipients []string
	// forward holds the recipients that must be relayed to a remote server.
	forward []string
}

// pluginMessage builds the processor message for the transaction's first
// local recipient.
func (s *Server) pluginMessage(tx transaction, data []byte, remoteAddr string) *plugins.Message {
	mailbox := ""
	if len(tx.mailboxes) > 0 {
		mailbox = tx.mailboxes[0]
	}
	recipient := ""
	if len(tx.localRecipients) == len(tx.mailboxes) && len(tx.localRecipients) > 0 {
		recipient = tx.localRecipients[0]
	}
	return s.pluginMessageForMailbox(tx, data, remoteAddr, mailbox, recipient)
}

// pluginMessageForMailbox builds the processor message for one local
// recipient. The message data and recipient list are copied so processors can
// modify them without affecting other recipients.
func (s *Server) pluginMessageForMailbox(tx transaction, data []byte, remoteAddr, mailbox, recipient string) *plugins.Message {
	message := &plugins.Message{
		Data:       append([]byte(nil), data...),
		From:       tx.from,
		Recipients: append([]string(nil), tx.recipients...),
		Recipient:  recipient,
		Metadata:   map[string]string{"peer": remoteAddr},
		Mailbox:    mailbox,
	}
	if mailbox != "" && s.Store != nil {
		if path, err := s.Store.MailboxPath(mailbox); err == nil {
			message.Maildir = path
		}
	}
	return message
}

// localDelivery pairs a processed message with the mailbox it is stored in.
type localDelivery struct {
	// mailbox is the local mailbox for the message.
	mailbox string
	// message is the processor output to store.
	message *plugins.Message
}

type recipientFailure struct {
	Recipient string
	Code      int
	Status    string
	Text      string
	Permanent bool
}

type deliveryOutcome struct {
	successes int
	failures  []recipientFailure
}

// processLocalRecipients runs the processor chain once per local recipient.
// Accepts and discards continue to the next recipient, but a reject or
// temporary failure fails the whole message and is returned.
func (s *Server) processLocalRecipients(ctx context.Context, tx transaction, data []byte, remoteAddr string) ([]localDelivery, plugins.Result) {
	deliveries := make([]localDelivery, 0, len(tx.mailboxes))
	for index, mailbox := range tx.mailboxes {
		recipient := ""
		if len(tx.localRecipients) == len(tx.mailboxes) {
			recipient = tx.localRecipients[index]
		}
		message := s.pluginMessageForMailbox(tx, data, remoteAddr, mailbox, recipient)
		result := plugins.Result{Decision: plugins.Accept}
		if s.Processors != nil {
			result = s.Processors.Process(ctx, message)
		}
		if result.Err != nil {
			s.logger().Warn("SMTP plugin failed", "mailbox", mailbox, "error", result.Err)
		}
		s.logger().Info("SMTP message processed", "mailbox", mailbox, "decision", result.Decision, "reason", cleanReason(result.Reason, ""))
		switch result.Decision {
		case plugins.Accept:
			deliveries = append(deliveries, localDelivery{mailbox: mailbox, message: message})
		case plugins.Discard:
			continue
		case plugins.Reject, plugins.TemporaryFailure:
			return nil, result
		default:
			return nil, plugins.Result{Decision: plugins.TemporaryFailure, Reason: "processor returned invalid decision"}
		}
	}
	return deliveries, plugins.Result{Decision: plugins.Accept}
}

// handle serves the SMTP conversation for one connection: it greets the
// peer, then dispatches EHLO, HELO, STARTTLS, AUTH, MAIL, RCPT, DATA, RSET,
// NOOP, and QUIT until the connection ends.
func (s *Server) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	logger := s.logger()
	remoteAddr := remoteAddress(conn)
	var authConnection *auth.Connection
	if s.AuthLimiter != nil {
		authConnection = s.AuthLimiter.NewConnection("smtp", remoteAddr)
	}
	_, tlsActive := conn.(*tls.Conn)
	reader := bufio.NewReaderSize(conn, 64*1024)
	writer := bufio.NewWriterSize(conn, 16*1024)
	write := func(format string, args ...any) error {
		if _, err := fmt.Fprintf(writer, format+"\r\n", args...); err != nil {
			return err
		}
		return writer.Flush()
	}
	if err := write("220 %s ESMTP MyMail", s.Hostname); err != nil {
		logger.Debug("SMTP greeting failed", "remote_addr", remoteAddr, "error", err)
		return
	}
	logger.Info("SMTP connection started", "remote_addr", remoteAddr, "hostname", s.Hostname)
	var tx transaction
	authenticated := false
	authUser := ""
	heloName := ""
	esmtp := false

	for {
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Minute))
		line, err := readLimitedLine(reader, maxSMTPLineBytes)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				_ = write("500 5.5.2 command line too long")
			}
			if !errors.Is(err, io.EOF) {
				logger.Debug("SMTP connection ended", "remote_addr", remoteAddr, "error", err)
			} else {
				logger.Info("SMTP connection ended", "remote_addr", remoteAddr)
			}
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			logger.Warn("SMTP invalid action", "remote_addr", remoteAddr, "reason", "command required")
			_ = write("500 5.5.2 command required")
			continue
		}
		command, argument := line, ""
		if index := strings.IndexByte(line, ' '); index >= 0 {
			command, argument = line[:index], strings.TrimSpace(line[index+1:])
		}
		command = strings.ToUpper(command)
		logger.Info("SMTP action", "remote_addr", remoteAddr, "command", command, "arguments", smtpLogArgument(command, argument), "authenticated", authenticated, "sender", tx.from, "recipients", len(tx.recipients))
		switch command {
		case "EHLO", "HELO":
			if !validSMTPHelloArgument(argument) {
				_ = write("501 5.5.4 domain required")
				continue
			}
			tx = transaction{}
			heloName = argument
			esmtp = command == "EHLO"
			if esmtp {
				startTLS := s.startTLSConfig() != nil && !tlsActive
				if _, err := fmt.Fprintf(writer, "250-%s\r\n250-SIZE %d\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n", s.Hostname, maxMessageBytes); err != nil {
					return
				}
				if startTLS {
					if _, err := fmt.Fprint(writer, "250-STARTTLS\r\n"); err != nil {
						return
					}
				}
				authReq := !(s.RequireSTARTTLS || s.RequireTLSForAuth) || tlsActive
				if authReq {
					if _, err := fmt.Fprint(writer, "250-AUTH PLAIN LOGIN\r\n"); err != nil {
						return
					}
				}
				if _, err := fmt.Fprint(writer, "250 PIPELINING\r\n"); err != nil || writer.Flush() != nil {
					return
				}
			} else if write("250 %s", s.Hostname) != nil {
				return
			}
		case "STARTTLS":
			if tlsActive {
				_ = write("503 5.5.1 TLS already active")
				continue
			}
			tlsConfig := s.startTLSConfig()
			if tlsConfig == nil {
				_ = write("454 4.7.0 TLS not available")
				continue
			}
			if err := write("220 2.0.0 ready to start TLS"); err != nil {
				return
			}
			tlsConn := tls.Server(conn, tlsConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			reader = bufio.NewReaderSize(conn, 64*1024)
			writer = bufio.NewWriterSize(conn, 16*1024)
			tlsActive = true
			tx = transaction{}
			authenticated = false
			authUser = ""
			heloName = ""
			esmtp = false
		case "AUTH":
			if authenticated {
				_ = write("503 5.5.1 already authenticated")
				continue
			}
			if tx.started {
				_ = write("503 5.5.1 cannot authenticate during a mail transaction")
				continue
			}
			if (s.RequireSTARTTLS || s.RequireTLSForAuth) && !tlsActive {
				_ = write("530 5.7.0 Must issue STARTTLS first")
				continue
			}
			if s.authenticate(ctx, argument, reader, write, &authenticated, &authUser, remoteAddr, authConnection) != nil {
				return
			}
		case "MAIL":
			if s.RequireSTARTTLS && !tlsActive {
				_ = write("530 5.7.0 Must issue STARTTLS first")
				continue
			}
			if tx.started {
				_ = write("503 5.5.1 nested MAIL command")
				continue
			}
			from, params, ok := parseSMTPPath(argument, "FROM:")
			if !ok {
				logger.Warn("SMTP MAIL rejected", "remote_addr", remoteAddr, "reason", "invalid sender")
				_ = write("501 5.5.4 invalid sender")
				continue
			}
			if response := validateMailParameters(params); response != "" {
				_ = write("%s", response)
				continue
			}
			if authenticated && s.SenderAllowed != nil && from != "" {
				allowed, checkErr := s.SenderAllowed(ctx, authUser, from)
				if checkErr != nil {
					_ = write("451 4.7.0 sender verification temporarily unavailable")
					continue
				}
				if !allowed {
					_ = write("553 5.7.1 sender address not owned by authenticated user")
					continue
				}
			}
			tx = transaction{started: true, from: from}
			logger.Info("SMTP sender accepted", "remote_addr", remoteAddr, "sender", from)
			if write("250 2.1.0 sender ok") != nil {
				return
			}
		case "VRFY":
			if write("252 2.5.0 cannot verify user, but will accept message and attempt delivery") != nil {
				return
			}
		case "RCPT":
			if !tx.started {
				logger.Warn("SMTP recipient rejected", "remote_addr", remoteAddr, "reason", "MAIL required")
				_ = write("503 5.5.1 send MAIL first")
				continue
			}
			address, params, ok := parseSMTPPath(argument, "TO:")
			if !ok {
				logger.Warn("SMTP recipient rejected", "remote_addr", remoteAddr, "reason", "invalid recipient")
				_ = write("501 5.5.4 invalid recipient")
				continue
			}
			if len(params) > 0 {
				_ = write("555 5.5.4 unsupported RCPT parameter")
				continue
			}
			if len(tx.recipients) >= 100 {
				_ = write("452 4.5.3 too many recipients")
				continue
			}
			if strings.EqualFold(address, "postmaster") {
				address = "postmaster@" + s.Hostname
			}
			mailbox, exists := s.Resolve(address)
			if exists {
				tx.recipients = append(tx.recipients, address)
				// A remote split instance has no local store, so local mailbox
				// recipients are returned to the local side over the split link.
				if s.Store == nil && s.SplitForward != nil {
					tx.forward = append(tx.forward, address)
					logger.Info("SMTP recipient accepted", "remote_addr", remoteAddr, "recipient", address, "route", "split-forward", "mailbox", mailbox)
				} else {
					tx.mailboxes = append(tx.mailboxes, mailbox)
					tx.localRecipients = append(tx.localRecipients, address)
					logger.Info("SMTP recipient accepted", "remote_addr", remoteAddr, "recipient", address, "route", "local", "mailbox", mailbox)
				}
			} else if !authenticated && s.RecipientsUnavailable != nil && s.RecipientsUnavailable() {
				logger.Warn("SMTP recipient rejected", "remote_addr", remoteAddr, "recipient", address, "reason", "local mailboxes temporarily unavailable")
				_ = write("451 4.3.0 local mailboxes temporarily unavailable")
			} else if domain, ok := recipientDomain(address); ok && s.LocalDomain != nil && !s.LocalDomain(domain) {
				if !authenticated {
					logger.Warn("SMTP recipient rejected", "remote_addr", remoteAddr, "recipient", address, "reason", "authentication required for forwarding")
					_ = write("530 5.7.0 authentication required for forwarding")
					continue
				}
				tx.recipients = append(tx.recipients, address)
				tx.forward = append(tx.forward, address)
				logger.Info("SMTP recipient accepted", "remote_addr", remoteAddr, "recipient", address, "route", "forward", "domain", domain)
			} else {
				logger.Warn("SMTP recipient rejected", "remote_addr", remoteAddr, "recipient", address, "reason", "mailbox unavailable")
				_ = write("550 5.1.1 mailbox unavailable")
				continue
			}
			if write("250 2.1.5 recipient ok") != nil {
				return
			}
		case "DATA":
			if len(tx.recipients) == 0 {
				logger.Warn("SMTP DATA rejected", "remote_addr", remoteAddr, "reason", "recipient required")
				_ = write("503 5.5.1 need RCPT TO first")
				continue
			}
			if write("354 End data with <CR><LF>.<CR><LF>") != nil {
				return
			}
			logger.Info("SMTP DATA started", "remote_addr", remoteAddr, "sender", tx.from, "recipients", len(tx.recipients))
			data, tooLarge, readErr := readData(reader)
			if readErr != nil {
				logger.Warn("SMTP DATA rejected", "remote_addr", remoteAddr, "error", readErr)
				_ = write("552 5.3.4 message too large or malformed")
				return
			}
			if tooLarge {
				logger.Warn("SMTP DATA rejected", "remote_addr", remoteAddr, "reason", "message too large")
				_ = write("552 5.3.4 message too large")
				tx = transaction{}
				continue
			}
			if countReceived(data) >= 100 {
				logger.Warn("SMTP DATA rejected", "remote_addr", remoteAddr, "reason", "Received hop limit exceeded")
				_ = write("554 5.4.6 too many Received headers")
				tx = transaction{}
				continue
			}
			data = append(receivedHeader(s.Hostname, remoteAddr, heloName, esmtp, tlsActive, authenticated), data...)
			if authenticated {
				fromAddresses, parseErr := messageFromAddresses(data)
				if parseErr != nil {
					_ = write("554 5.6.0 invalid message originator: %s", cleanReason(parseErr.Error(), "invalid From or Sender header"))
					tx = transaction{}
					continue
				}
				var senderRejected bool
				var senderCheckErr error
				if s.SenderAllowed != nil {
					for _, address := range fromAddresses {
						allowed, checkErr := s.SenderAllowed(ctx, authUser, address)
						if checkErr != nil {
							senderCheckErr = checkErr
							break
						}
						if !allowed {
							senderRejected = true
							break
						}
					}
				}
				if senderCheckErr != nil {
					_ = write("451 4.7.0 sender verification temporarily unavailable")
					tx = transaction{}
					continue
				}
				if senderRejected {
					_ = write("550 5.7.1 From address not owned by authenticated user")
					tx = transaction{}
					continue
				}
			}
			logger.Info("SMTP message received", "remote_addr", remoteAddr, "from", tx.from, "to", tx.recipients, "subject", messageSubject(data), "message_id", MessageID(data), "sender", tx.from, "recipients", len(tx.recipients), "bytes", len(data))
			result := plugins.Result{Decision: plugins.Accept}
			var deliveries []localDelivery
			if len(tx.mailboxes) > 0 && s.Store != nil {
				deliveries, result = s.processLocalRecipients(ctx, tx, data, remoteAddr)
			}
			switch result.Decision {
			case plugins.Reject:
				logger.Warn("SMTP message rejected", "remote_addr", remoteAddr, "reason", cleanReason(result.Reason, "message rejected"))
				_ = write("550 5.7.1 %s", cleanReason(result.Reason, "message rejected"))
			case plugins.TemporaryFailure:
				logger.Warn("SMTP message processing failed", "remote_addr", remoteAddr, "reason", cleanReason(result.Reason, "message processing temporarily unavailable"))
				_ = write("451 4.7.0 %s", cleanReason(result.Reason, "message processing temporarily unavailable"))
			case plugins.Discard:
				logger.Info("SMTP message discarded", "remote_addr", remoteAddr)
				_ = write("250 2.0.0 message accepted")
			default:
				outcome, err := s.deliverProcessed(ctx, tx, deliveries, data)
				if err != nil {
					logger.Warn("SMTP delivery failed", "remote_addr", remoteAddr, "error", err)
					if errors.Is(err, errDKIMSigning) {
						_ = write("451 4.7.0 DKIM signing failed")
					} else {
						_ = write("451 4.3.0 delivery temporarily unavailable")
					}
				} else if len(outcome.failures) > 0 && outcome.successes > 0 {
					logger.Warn("SMTP partial delivery", "remote_addr", remoteAddr, "delivered", outcome.successes, "failed", len(outcome.failures))
					_ = write("250 2.0.0 message accepted for delivery")
					s.sendBounce(ctx, tx.from, data, outcome.failures)
				} else if len(outcome.failures) > 0 && allFailuresPermanent(outcome.failures) {
					_ = write("554 5.4.0 all recipients failed permanently")
				} else if len(outcome.failures) > 0 {
					_ = write("451 4.4.0 all recipients failed temporarily")
				} else {
					logger.Info("SMTP delivery completed", "remote_addr", remoteAddr, "local_recipients", len(deliveries), "forwarded_recipients", len(tx.forward), "bytes", len(data))
					_ = write("250 2.0.0 message accepted for delivery")
				}
			}
			tx = transaction{}
		case "RSET":
			tx = transaction{}
			logger.Info("SMTP transaction reset", "remote_addr", remoteAddr)
			if write("250 2.0.0 reset") != nil {
				return
			}
		case "NOOP":
			if write("250 2.0.0 ok") != nil {
				return
			}
		case "QUIT":
			logger.Info("SMTP connection closing", "remote_addr", remoteAddr)
			_ = write("221 2.0.0 closing connection")
			return
		default:
			logger.Warn("SMTP invalid action", "remote_addr", remoteAddr, "command", command, "reason", "command not implemented")
			_ = write("502 5.5.1 command not implemented")
		}
	}
}

// deliver stores a single message in every one of the transaction's local
// mailboxes and relays any remaining recipients.
func (s *Server) deliver(ctx context.Context, tx transaction, message *plugins.Message) error {
	deliveries := make([]localDelivery, 0, len(tx.mailboxes))
	for _, mailbox := range tx.mailboxes {
		deliveries = append(deliveries, localDelivery{mailbox: mailbox, message: message})
	}
	outcome, err := s.deliverProcessed(ctx, tx, deliveries, message.Data)
	if err != nil {
		return err
	}
	return outcomeError(outcome)
}

// deliverProcessed stores the accepted local deliveries and relays the
// forwarded recipients, using the split forwarder when configured and direct
// MX relay otherwise.
func (s *Server) deliverProcessed(ctx context.Context, tx transaction, deliveries []localDelivery, forwardData []byte) (deliveryOutcome, error) {
	s.warnIfForwardingSenderIsExternal(tx, forwardData)
	var outcome deliveryOutcome
	if len(tx.forward) > 0 {
		signed, err := s.SignDKIM(tx.from, tx.forward, forwardData)
		if err != nil {
			return outcome, fmt.Errorf("%w: %w", errDKIMSigning, err)
		}
		forwardData = signed
	}
	for _, delivery := range deliveries {
		data := withReturnPath(tx.from, delivery.message.Data)
		delivered, err := s.Store.DeliverToFolder(delivery.mailbox, delivery.message.Folder, data)
		if err != nil {
			return outcome, err
		}
		outcome.successes++
		s.logger().Info("SMTP local delivery completed", "mailbox", delivery.mailbox, "folder", delivery.message.Folder, "filename", delivered.Filename, "bytes", len(data))
	}
	for _, recipient := range tx.forward {
		var err error
		if s.SplitForward != nil {
			fallback := func(ctx context.Context, from, recipient string, data []byte) error {
				return s.relayMX(ctx, from, recipient, data)
			}
			err = s.SplitForward(ctx, tx.from, recipient, forwardData, fallback)
		} else {
			err = s.relayMX(ctx, tx.from, recipient, forwardData)
		}
		if err != nil {
			failure := recipientFailureFromError(recipient, err)
			outcome.failures = append(outcome.failures, failure)
			s.logger().Warn("SMTP recipient delivery failed", "recipient", recipient, "permanent", failure.Permanent, "error", err)
			continue
		}
		outcome.successes++
	}
	return outcome, nil
}

func outcomeError(outcome deliveryOutcome) error {
	if len(outcome.failures) == 0 {
		return nil
	}
	return fmt.Errorf("delivery to %s failed: %s", outcome.failures[0].Recipient, outcome.failures[0].Text)
}

func allFailuresPermanent(failures []recipientFailure) bool {
	if len(failures) == 0 {
		return false
	}
	for _, failure := range failures {
		if !failure.Permanent {
			return false
		}
	}
	return true
}

// warnIfForwardingSenderIsExternal logs a warning when a message with a
// non-local sender is being forwarded, since recipient SPF and DMARC checks
// are likely to fail.
func (s *Server) warnIfForwardingSenderIsExternal(tx transaction, data []byte) {
	if len(tx.forward) == 0 || s.LocalDomain == nil || tx.from == "" {
		return
	}
	hasExternalRecipient := false
	for _, recipient := range tx.forward {
		domain, ok := recipientDomain(recipient)
		if !ok || !s.LocalDomain(domain) {
			hasExternalRecipient = true
			break
		}
	}
	if !hasExternalRecipient {
		return
	}
	envelopeDomain, ok := recipientDomain(tx.from)
	if !ok {
		return
	}
	envelopeIsLocal := s.LocalDomain(envelopeDomain)
	headerFrom := ""
	headerIsLocal := true
	if message, err := mail.ReadMessage(bytes.NewReader(data)); err == nil {
		if address, err := mail.ParseAddress(message.Header.Get("From")); err == nil {
			if domain, ok := recipientDomain(address.Address); ok {
				headerFrom = address.Address
				headerIsLocal = s.LocalDomain(domain)
				if envelopeIsLocal && !headerIsLocal {
					envelopeDomain = domain
				}
			}
		}
	}
	if envelopeIsLocal && headerIsLocal {
		return
	}
	s.logger().Warn("SMTP forwarding sender domain is not local", "sender", tx.from, "header_from", headerFrom, "domain", envelopeDomain, "reason", "recipient SPF/DMARC checks will likely fail")
}

// Relay forwards a message to an external recipient using the configured MX
// lookup and SMTP relay path.
func (s *Server) Relay(ctx context.Context, from, recipient string, data []byte) error {
	return s.relayMX(ctx, from, recipient, data)
}

// DeliverLocal processes and stores a message for a local mailbox. It is used
// by the local side when receiving mail over the split link.
func (s *Server) DeliverLocal(ctx context.Context, from, recipient string, data []byte) error {
	if s.Store == nil {
		return errors.New("local delivery store is not configured")
	}
	if s.Resolve == nil {
		return errors.New("local recipient resolver is not configured")
	}
	mailbox, ok := s.Resolve(recipient)
	if !ok {
		return fmt.Errorf("unknown local mailbox %s", recipient)
	}
	tx := transaction{
		started:         true,
		from:            from,
		recipients:      []string{recipient},
		mailboxes:       []string{mailbox},
		localRecipients: []string{recipient},
	}
	deliveries, result := s.processLocalRecipients(ctx, tx, data, "split")
	switch result.Decision {
	case plugins.Accept:
		outcome, err := s.deliverProcessed(ctx, transaction{from: from}, deliveries, data)
		if err != nil {
			return err
		}
		return outcomeError(outcome)
	case plugins.Discard:
		return nil
	case plugins.Reject:
		return fmt.Errorf("local delivery rejected: %s", cleanReason(result.Reason, "message rejected"))
	case plugins.TemporaryFailure:
		return fmt.Errorf("local delivery temporarily failed: %s", cleanReason(result.Reason, "message processing temporarily unavailable"))
	default:
		return errors.New("local delivery processor returned invalid decision")
	}
}

// Submit processes a message received by the remote SMTP server through the
// local server's normal delivery and forwarding paths.
func (s *Server) Submit(ctx context.Context, from, recipient string, data []byte) error {
	if s.Resolve == nil {
		return errors.New("local recipient resolver is not configured")
	}
	if _, ok := s.Resolve(recipient); ok {
		return s.DeliverLocal(ctx, from, recipient, data)
	}
	tx := transaction{started: true, from: from, forward: []string{recipient}}
	outcome, err := s.deliverProcessed(ctx, tx, nil, data)
	if err != nil {
		return err
	}
	return outcomeError(outcome)
}

func (s *Server) sendBounce(ctx context.Context, sender string, original []byte, failures []recipientFailure) {
	if strings.TrimSpace(sender) == "" || sender == "<>" || len(failures) == 0 {
		return
	}
	dsn := buildDSN(s.Hostname, sender, original, failures, time.Now())
	if err := s.Submit(ctx, "", sender, dsn); err != nil {
		s.logger().Warn("SMTP delivery status notification failed", "recipient", sender, "error", err)
	}
}

// SignDKIM adds a DKIM signature when configured.
func (s *Server) SignDKIM(from string, recipients []string, data []byte) ([]byte, error) {
	if s.DKIMSigner == nil {
		return data, nil
	}
	domain := ""
	if len(recipients) > 0 {
		domain, _ = recipientDomain(recipients[0])
	}
	signed, err := s.DKIMSigner(data)
	if err != nil {
		s.logger().Warn("SMTP DKIM signing failed", "domain", domain, "recipients", recipients, "sender", from, "error", err)
		return nil, err
	}
	s.logger().Info("SMTP DKIM signature added", "domain", domain, "recipients", recipients, "sender", from)
	return signed, nil
}

// relayMX relays a message to an external recipient by connecting to the
// recipient domain's MX hosts in priority order. Each attempt uses STARTTLS
// when the server offers it, and a permanent (5xx) response stops the
// fallback to the next MX host.
func (s *Server) relayMX(ctx context.Context, from, recipient string, data []byte) error {
	domain, ok := recipientDomain(recipient)
	if !ok {
		return errors.New("invalid forwarding recipient")
	}
	messageID := MessageID(data)
	lookup := s.LookupMX
	if lookup == nil {
		lookup = net.DefaultResolver.LookupMX
	}
	records, err := lookup(ctx, domain)
	if err != nil {
		s.logger().Warn("SMTP MX lookup failed", "domain", domain, "recipient", recipient, "error", err)
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			addresses, ipErr := s.lookupIP(ctx, domain)
			if ipErr != nil {
				var ipDNSErr *net.DNSError
				if errors.As(ipErr, &ipDNSErr) && ipDNSErr.IsNotFound {
					permanent := smtpResponseError{Code: 556, Text: "5.1.10 recipient domain does not exist"}
					return fmt.Errorf("lookup address records for %s: %w", domain, permanent)
				}
				return fmt.Errorf("lookup address records for %s: %w", domain, ipErr)
			}
			if len(addresses) == 0 {
				permanent := smtpResponseError{Code: 556, Text: "5.1.10 recipient domain has no mail hosts"}
				return fmt.Errorf("lookup address records for %s: %w", domain, permanent)
			}
			records = []*net.MX{{Host: domain}}
		} else {
			return fmt.Errorf("lookup MX for %s: %w", domain, err)
		}
	}
	if len(records) == 0 {
		records = []*net.MX{{Host: domain}}
	}
	usable := make([]*net.MX, 0, len(records))
	for _, record := range records {
		if record == nil {
			continue
		}
		if strings.TrimSpace(record.Host) == "." {
			permanent := smtpResponseError{Code: 556, Text: "5.1.10 recipient domain does not accept mail"}
			return fmt.Errorf("forward message to %s: %w", recipient, permanent)
		}
		usable = append(usable, record)
	}
	records = usable
	if len(records) == 0 {
		return errors.New("no usable MX record")
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].Pref < records[j].Pref })
	for start := 0; start < len(records); {
		end := start + 1
		for end < len(records) && records[end].Pref == records[start].Pref {
			end++
		}
		mathrand.Shuffle(end-start, func(i, j int) {
			records[start+i], records[start+j] = records[start+j], records[start+i]
		})
		start = end
	}
	var lastErr error
	for _, record := range records {
		host := strings.TrimSuffix(strings.TrimSpace(record.Host), ".")
		if host == "" {
			continue
		}
		s.logger().Info("SMTP forwarding attempt", "domain", domain, "recipient", recipient, "mx_host", host, "sender", from, "message_id", messageID)
		connection, dialErr := s.dialSMTP(ctx, net.JoinHostPort(host, "25"))
		if dialErr != nil {
			s.logger().Warn("SMTP forwarding connection failed", "domain", domain, "recipient", recipient, "mx_host", host, "message_id", messageID, "error", dialErr)
			lastErr = dialErr
			continue
		}
		response, tlsUsed, tlsVerified, relayErr := relaySMTP(connection, s.Hostname, host, from, recipient, data, true, s.logger())
		_ = connection.Close()
		if errors.Is(relayErr, errSMTPStartTLSHandshake) {
			s.logger().Warn("SMTP relay STARTTLS handshake failed; retrying MX in plaintext", "domain", domain, "recipient", recipient, "mx_host", host, "message_id", messageID, "error", relayErr)
			connection, dialErr = s.dialSMTP(ctx, net.JoinHostPort(host, "25"))
			if dialErr != nil {
				s.logger().Warn("SMTP forwarding plaintext retry connection failed", "domain", domain, "recipient", recipient, "mx_host", host, "message_id", messageID, "error", dialErr)
				lastErr = dialErr
				continue
			}
			response, tlsUsed, tlsVerified, relayErr = relaySMTP(connection, s.Hostname, host, from, recipient, data, false, s.logger())
			_ = connection.Close()
		}
		if relayErr == nil {
			s.logger().Info("SMTP forwarding completed", "domain", domain, "recipient", recipient, "mx_host", host, "bytes", len(data), "message_id", messageID, "response", response, "tls", tlsUsed, "tls_verified", tlsVerified)
			return nil
		}
		s.logger().Warn("SMTP forwarding attempt failed", "domain", domain, "recipient", recipient, "mx_host", host, "message_id", messageID, "error", relayErr)
		lastErr = relayErr
		if isPermanent(relayErr) {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no usable MX record")
	}
	return fmt.Errorf("forward message to %s: %w", recipient, lastErr)
}

func (s *Server) lookupIP(ctx context.Context, domain string) ([]net.IPAddr, error) {
	if s.LookupIP != nil {
		return s.LookupIP(ctx, domain)
	}
	return net.DefaultResolver.LookupIPAddr(ctx, domain)
}

// dialSMTP opens a connection to an MX host using the configured dialer, or
// a dialer with a 30-second timeout when none is configured.
func (s *Server) dialSMTP(ctx context.Context, address string) (net.Conn, error) {
	if s.DialSMTP != nil {
		return s.DialSMTP(ctx, address)
	}
	network := strings.TrimSpace(s.RelayNetwork)
	if network == "" {
		network = "tcp"
	}
	return (&net.Dialer{Timeout: 30 * time.Second}).DialContext(ctx, network, address)
}

// smtpResponseError reports an unexpected SMTP response code and its text.
type smtpResponseError struct {
	// Code is the three-digit SMTP status code.
	Code int
	// Text is the response text with the status codes removed.
	Text string
}

func (e smtpResponseError) Error() string { return fmt.Sprintf("SMTP %d %s", e.Code, e.Text) }

func smtpResponseFromError(err error) (smtpResponseError, bool) {
	var response smtpResponseError
	if errors.As(err, &response) {
		return response, true
	}
	var responsePointer *smtpResponseError
	if errors.As(err, &responsePointer) && responsePointer != nil {
		return *responsePointer, true
	}
	return smtpResponseError{}, false
}

func isPermanent(err error) bool {
	if err == nil {
		return false
	}
	if response, ok := smtpResponseFromError(err); ok {
		return response.Code >= 500 && response.Code < 600
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return true
	}
	return smtp5xxPattern.MatchString(err.Error())
}

func recipientFailureFromError(recipient string, err error) recipientFailure {
	text := err.Error()
	code := 0
	if response, ok := smtpResponseFromError(err); ok {
		code = response.Code
		if response.Text != "" {
			text = response.Text
		}
	} else if match := smtpCodePattern.FindStringSubmatchIndex(err.Error()); len(match) == 4 {
		code, _ = strconv.Atoi(err.Error()[match[2]:match[3]])
		text = err.Error()[match[1]:]
	}
	permanent := isPermanent(err)
	if code == 0 {
		if permanent {
			code = 554
		} else {
			code = 451
		}
	}
	status := ""
	if match := enhancedStatusPattern.FindStringSubmatchIndex(strings.TrimSpace(text)); len(match) == 4 && match[0] == 0 {
		trimmed := strings.TrimSpace(text)
		status = trimmed[match[2]:match[3]]
		text = strings.TrimSpace(trimmed[match[1]:])
	}
	if status == "" {
		if permanent {
			status = "5.4.0"
		} else {
			status = "4.4.0"
		}
	}
	text = cleanReason(text, "delivery failed")
	if len(text) > 512 {
		text = text[:512]
	}
	return recipientFailure{Recipient: recipient, Code: code, Status: status, Text: text, Permanent: permanent}
}

// errSMTPStartTLSHandshake identifies a failed relay STARTTLS handshake, which
// relayMX treats as a reason to retry the MX host in plaintext.
var errSMTPStartTLSHandshake = errors.New("SMTP STARTTLS handshake failed")

// relaySMTP sends a message over an open SMTP connection and returns the
// final acceptance response, whether TLS was used, and whether the TLS
// certificate verified successfully.
func relaySMTP(connection net.Conn, hostname, mxHost, from, recipient string, data []byte, allowSTARTTLS bool, logger *slog.Logger) (string, bool, bool, error) {
	reader := bufio.NewReaderSize(connection, 16*1024)
	writer := bufio.NewWriterSize(connection, 16*1024)
	if _, err := readSMTPResponse(reader, 220); err != nil {
		return "", false, false, err
	}
	capabilities, err := sendSMTPHello(reader, writer, hostname)
	if err != nil {
		return "", false, false, err
	}
	tlsUsed := false
	tlsVerified := false
	if allowSTARTTLS && hasSMTPCapability(capabilities, "STARTTLS") {
		if err := sendSMTPCommand(reader, writer, 220, "STARTTLS"); err != nil {
			return "", false, false, err
		}
		tlsConnection := tls.Client(connection, &tls.Config{
			ServerName:         strings.TrimSuffix(strings.TrimSpace(mxHost), "."),
			InsecureSkipVerify: true,
		})
		if err := tlsConnection.Handshake(); err != nil {
			return "", false, false, fmt.Errorf("%w: %v", errSMTPStartTLSHandshake, err)
		}
		tlsUsed = true
		if err := verifySMTPServerCertificate(tlsConnection.ConnectionState(), mxHost); err != nil {
			if logger != nil {
				logger.Warn("SMTP relay TLS certificate verification failed", "mx_host", mxHost, "error", err)
			}
		} else {
			tlsVerified = true
		}
		connection = tlsConnection
		reader = bufio.NewReaderSize(connection, 16*1024)
		writer = bufio.NewWriterSize(connection, 16*1024)
		capabilities, err = sendSMTPHello(reader, writer, hostname)
		if err != nil {
			return "", tlsUsed, tlsVerified, err
		}
	}
	messageSize := smtpMessageSize(data)
	mailCommand := fmt.Sprintf("MAIL FROM:<%s>", from)
	if hasSMTPCapability(capabilities, "SIZE") {
		if peerLimit, ok := smtpSizeLimit(capabilities); ok && messageSize > peerLimit {
			return "", tlsUsed, tlsVerified, smtpResponseError{Code: 552, Text: "5.3.4 message exceeds peer SIZE limit"}
		}
		mailCommand += fmt.Sprintf(" SIZE=%d", messageSize)
	}
	if contains8BitData(data) {
		if !hasSMTPCapability(capabilities, "8BITMIME") {
			return "", tlsUsed, tlsVerified, smtpResponseError{Code: 554, Text: "5.6.3 peer does not support 8BITMIME"}
		}
		mailCommand += " BODY=8BITMIME"
	}
	if err := sendSMTPCommand(reader, writer, 250, "%s", mailCommand); err != nil {
		return "", tlsUsed, tlsVerified, err
	}
	if err := sendSMTPCommand(reader, writer, 250, "RCPT TO:<%s>", recipient); err != nil {
		return "", tlsUsed, tlsVerified, err
	}
	if err := sendSMTPCommand(reader, writer, 354, "DATA"); err != nil {
		return "", tlsUsed, tlsVerified, err
	}
	if err := writeSMTPData(writer, data); err != nil {
		return "", tlsUsed, tlsVerified, err
	}
	if err := writer.Flush(); err != nil {
		return "", tlsUsed, tlsVerified, err
	}
	response, err := readSMTPResponse(reader, 250)
	if err != nil {
		return "", tlsUsed, tlsVerified, err
	}
	_, _ = fmt.Fprint(writer, "QUIT\r\n")
	_ = writer.Flush()
	return "250 " + strings.TrimSpace(response), tlsUsed, tlsVerified, nil
}

func smtpSizeLimit(capabilities []string) (uint64, bool) {
	for _, line := range capabilities {
		if len(line) < 4 {
			continue
		}
		fields := strings.Fields(line[4:])
		if len(fields) == 0 || !strings.EqualFold(fields[0], "SIZE") || len(fields) < 2 {
			continue
		}
		limit, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, false
		}
		return limit, true
	}
	return 0, false
}

func smtpMessageSize(data []byte) uint64 {
	normalized := append([]byte(nil), data...)
	normalized = bytes.ReplaceAll(normalized, []byte("\r\n"), []byte("\n"))
	normalized = bytes.ReplaceAll(normalized, []byte("\r"), []byte("\n"))
	if len(normalized) == 0 || normalized[len(normalized)-1] != '\n' {
		normalized = append(normalized, '\n')
	}
	size := uint64(len(normalized))
	for _, character := range normalized {
		if character == '\n' {
			size++
		}
	}
	return size
}

func contains8BitData(data []byte) bool {
	for _, character := range data {
		if character >= 0x80 {
			return true
		}
	}
	return false
}

// sendSMTPHello greets the server with EHLO and returns its advertised
// capabilities, falling back to HELO when the server rejects EHLO with a
// permanent error.
func sendSMTPHello(reader *bufio.Reader, writer *bufio.Writer, hostname string) ([]string, error) {
	lines, err := sendSMTPCommandLines(reader, writer, 250, "EHLO %s", hostname)
	if err == nil {
		return lines, nil
	}
	response, ok := err.(smtpResponseError)
	if !ok || response.Code < 500 || response.Code >= 600 {
		return nil, err
	}
	if err := sendSMTPCommand(reader, writer, 250, "HELO %s", hostname); err != nil {
		return nil, err
	}
	return nil, nil
}

// hasSMTPCapability reports whether an EHLO response advertises the
// capability.
func hasSMTPCapability(lines []string, capability string) bool {
	for _, line := range lines {
		if len(line) < 4 {
			continue
		}
		fields := strings.Fields(line[4:])
		if len(fields) > 0 && strings.EqualFold(fields[0], capability) {
			return true
		}
	}
	return false
}

// verifySMTPServerCertificate checks the server's leaf certificate against
// the expected MX hostname, treating the remaining peer certificates as
// intermediates.
func verifySMTPServerCertificate(state tls.ConnectionState, serverName string) error {
	if len(state.PeerCertificates) == 0 {
		return errors.New("SMTP relay did not present a certificate")
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range state.PeerCertificates[1:] {
		intermediates.AddCert(certificate)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
		DNSName:       strings.TrimSuffix(strings.TrimSpace(serverName), "."),
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

// sendSMTPCommand writes the formatted command, flushes it, and waits for
// the expected response code.
func sendSMTPCommand(reader *bufio.Reader, writer *bufio.Writer, expected int, format string, args ...any) error {
	if _, err := fmt.Fprintf(writer, format+"\r\n", args...); err != nil {
		return err
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	_, err := readSMTPResponse(reader, expected)
	return err
}

// sendSMTPCommandLines writes the formatted command, flushes it, and returns
// every line of the response for the expected code.
func sendSMTPCommandLines(reader *bufio.Reader, writer *bufio.Writer, expected int, format string, args ...any) ([]string, error) {
	if _, err := fmt.Fprintf(writer, format+"\r\n", args...); err != nil {
		return nil, err
	}
	if err := writer.Flush(); err != nil {
		return nil, err
	}
	return readSMTPResponseLines(reader, expected)
}

// readSMTPResponse reads a complete multi-line SMTP response and returns its
// text with the status codes removed.
func readSMTPResponse(reader *bufio.Reader, expected int) (string, error) {
	lines, err := readSMTPResponseLines(reader, expected)
	if err != nil {
		return "", err
	}
	parts := make([]string, 0, len(lines))
	for _, line := range lines {
		if len(line) > 4 {
			parts = append(parts, line[4:])
		}
	}
	return strings.Join(parts, " "), nil
}

// readSMTPResponseLines reads a complete SMTP response, which may span
// multiple continuation lines, and validates its status code.
func readSMTPResponseLines(reader *bufio.Reader, expected int) ([]string, error) {
	var text strings.Builder
	var lines []string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		if len(line) < 3 {
			return nil, errors.New("malformed SMTP response")
		}
		code, parseErr := strconv.Atoi(line[:3])
		if parseErr != nil {
			return nil, errors.New("malformed SMTP response code")
		}
		if text.Len() > 0 {
			text.WriteByte(' ')
		}
		if len(line) > 4 {
			text.WriteString(line[4:])
		}
		if len(line) < 4 || line[3] != '-' {
			if code != expected {
				return nil, smtpResponseError{Code: code, Text: text.String()}
			}
			return lines, nil
		}
	}
}

// writeSMTPData writes the message to the wire, normalizing line endings,
// applying dot stuffing, and terminating the data with a lone dot.
func writeSMTPData(writer *bufio.Writer, data []byte) error {
	normalized := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	normalized = bytes.ReplaceAll(normalized, []byte("\r"), []byte("\n"))
	if len(normalized) == 0 || normalized[len(normalized)-1] != '\n' {
		normalized = append(normalized, '\n')
	}
	lines := bytes.Split(normalized, []byte{'\n'})
	for index, line := range lines {
		if index == len(lines)-1 && len(line) == 0 {
			break
		}
		if len(line) > 0 && line[0] == '.' {
			if err := writer.WriteByte('.'); err != nil {
				return err
			}
		}
		if _, err := writer.Write(line); err != nil {
			return err
		}
		if _, err := writer.WriteString("\r\n"); err != nil {
			return err
		}
	}
	_, err := writer.WriteString(".\r\n")
	return err
}

// recipientDomain extracts the lowercased domain from an SMTP address,
// stripping any trailing dot.
func recipientDomain(address string) (string, bool) {
	address = strings.TrimSpace(address)
	separator := strings.LastIndexByte(address, '@')
	if separator <= 0 || separator == len(address)-1 || strings.ContainsAny(address, " \t\r\n") {
		return "", false
	}
	domain := strings.TrimSuffix(strings.ToLower(address[separator+1:]), ".")
	if domain == "" || strings.Contains(domain, "@") {
		return "", false
	}
	return domain, true
}

// authenticate runs the AUTH exchange, supporting the PLAIN and LOGIN
// mechanisms with per-connection throttling. It returns a non-nil error only
// when the connection itself has failed and should be closed; failed
// attempts are reported to the peer with an SMTP response and the
// conversation continues.
func (s *Server) authenticate(ctx context.Context, argument string, reader *bufio.Reader, write func(string, ...any) error, authenticated *bool, authUser *string, remoteAddr string, authConnection *auth.Connection) error {
	mechanism, initial, hasInitial := strings.Cut(argument, " ")
	mechanism = strings.ToUpper(mechanism)
	initial = strings.TrimSpace(initial)
	username := ""
	logResult := func(success bool, reason string) {
		s.logger().Info("SMTP authentication", "remote_addr", remoteAddr, "mechanism", mechanism, "username", username, "success", success, "reason", reason)
	}
	throttleResponse := func(err error) error {
		if errors.Is(err, auth.ErrConnectionLimit) {
			logResult(false, "connection authentication limit exceeded")
			_ = write("421 4.7.0 too many authentication attempts")
			return err
		}
		logResult(false, "authentication backoff")
		return write("454 4.7.0 authentication temporarily unavailable")
	}
	checkThrottle := func() error {
		if authConnection == nil {
			return nil
		}
		return authConnection.Allow(username)
	}
	failAuthentication := func(response, reason string) error {
		if err := checkThrottle(); err != nil {
			return throttleResponse(err)
		}
		if authConnection != nil {
			time.Sleep(authConnection.Failure(username))
		}
		logResult(false, reason)
		return write(response)
	}
	syntaxError := func(response, reason string) error {
		logResult(false, reason)
		return write(response)
	}
	readResponse := func() (string, bool, error) {
		line, err := readLimitedAuthLine(reader, write)
		if err != nil {
			return "", false, err
		}
		response := strings.TrimSpace(line)
		if response == "*" {
			logResult(false, "authentication cancelled")
			return "", true, write("501 5.0.0 authentication cancelled")
		}
		return response, false, nil
	}
	decodeResponse := func(response string) ([]byte, error) {
		if response == "=" {
			return nil, nil
		}
		return base64.StdEncoding.DecodeString(response)
	}
	if s.Authenticate == nil && s.AuthenticateContext == nil {
		logResult(false, "authentication unavailable")
		return write("502 5.5.1 authentication unavailable")
	}
	var password string
	if mechanism == "PLAIN" {
		if hasInitial && initial == "*" {
			logResult(false, "authentication cancelled")
			return write("501 5.0.0 authentication cancelled")
		}
		if !hasInitial {
			if err := write("334 "); err != nil {
				return err
			}
			response, cancelled, err := readResponse()
			if err != nil {
				return err
			}
			if cancelled {
				return nil
			}
			initial, hasInitial = response, true
		}
		decoded, err := decodeResponse(initial)
		if err != nil {
			return syntaxError("501 5.5.2 invalid base64 response", "invalid base64 response")
		}
		parts := strings.Split(string(decoded), "\x00")
		if len(parts) != 3 {
			return syntaxError("501 5.5.2 invalid PLAIN response", "invalid PLAIN response")
		}
		username, password = parts[1], parts[2]
		if parts[0] != "" && parts[0] != username {
			return failAuthentication("535 5.7.8 authorization identity mismatch", "authorization identity mismatch")
		}
	} else if mechanism == "LOGIN" {
		if hasInitial && initial == "*" {
			logResult(false, "authentication cancelled")
			return write("501 5.0.0 authentication cancelled")
		}
		usernameResponse := initial
		if !hasInitial {
			if err := write("334 VXNlcm5hbWU6"); err != nil {
				return err
			}
			response, cancelled, err := readResponse()
			if err != nil {
				return err
			}
			if cancelled {
				return nil
			}
			usernameResponse = response
		}
		usernameBytes, err := decodeResponse(usernameResponse)
		if err != nil {
			return syntaxError("501 5.5.2 invalid base64 response", "invalid base64 response")
		}
		username = string(usernameBytes)
		if err := write("334 UGFzc3dvcmQ6"); err != nil {
			return err
		}
		passwordResponse, cancelled, err := readResponse()
		if err != nil {
			return err
		}
		if cancelled {
			return nil
		}
		passwordBytes, err := decodeResponse(passwordResponse)
		if err != nil {
			return syntaxError("501 5.5.2 invalid base64 response", "invalid base64 response")
		}
		password = string(passwordBytes)
	} else {
		return failAuthentication("504 5.5.4 unsupported authentication mechanism", "unsupported authentication mechanism")
	}
	if err := checkThrottle(); err != nil {
		return throttleResponse(err)
	}
	accepted := false
	if s.AuthenticateContext != nil {
		var err error
		accepted, err = s.AuthenticateContext(ctx, username, password)
		if err != nil {
			logResult(false, "authentication temporarily unavailable")
			return write("454 4.7.0 authentication temporarily unavailable")
		}
	} else {
		accepted = s.Authenticate(username, password)
	}
	if !accepted {
		if authConnection != nil {
			time.Sleep(authConnection.Failure(username))
		}
		logResult(false, "invalid credentials")
		return write("535 5.7.8 authentication credentials invalid")
	}
	if authConnection != nil {
		authConnection.Success(username)
	}
	*authenticated = true
	*authUser = username
	logResult(true, "authentication successful")
	return write("235 2.7.0 authentication successful")
}

// remoteAddress returns the connection's peer address for logging, or
// "unknown" when it is not available.
func remoteAddress(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return "unknown"
	}
	return conn.RemoteAddr().String()
}

// smtpLogArgument redacts command arguments that may contain credentials.
func smtpLogArgument(command, argument string) string {
	if command == "AUTH" {
		mechanism, _, _ := strings.Cut(argument, " ")
		if mechanism == "" {
			return "[REDACTED]"
		}
		return mechanism + " [REDACTED]"
	}
	return argument
}

func validSMTPHelloArgument(argument string) bool {
	return argument != "" && len(argument) <= 255 && !strings.ContainsAny(argument, " \t\r\n\x00")
}

func validateMailParameters(params map[string]string) string {
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := params[name]
		switch name {
		case "SIZE":
			size, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				if errors.Is(err, strconv.ErrRange) {
					return "552 5.3.4 message size exceeds fixed maximum message size"
				}
				return "501 5.5.4 invalid SIZE parameter"
			}
			if size > maxMessageBytes {
				return "552 5.3.4 message size exceeds fixed maximum message size"
			}
		case "BODY":
			if !strings.EqualFold(value, "7BIT") && !strings.EqualFold(value, "8BITMIME") {
				return "555 5.5.4 unsupported BODY parameter"
			}
		default:
			return "555 5.5.4 unsupported MAIL parameter"
		}
	}
	return ""
}

// parseSMTPPath extracts the address and ESMTP parameters from a path such as
// "FROM:<sender@example.test> BODY=8BITMIME", validating the given prefix.
func parseSMTPPath(argument, prefix string) (string, map[string]string, bool) {
	if len(argument) < len(prefix) || !strings.EqualFold(argument[:len(prefix)], prefix) {
		return "", nil, false
	}
	path := strings.TrimSpace(argument[len(prefix):])
	if len(path) < 2 || path[0] != '<' {
		return "", nil, false
	}
	closing := smtpPathClose(path)
	if closing < 0 {
		return "", nil, false
	}
	if closing+1 < len(path) && path[closing+1] != ' ' && path[closing+1] != '\t' {
		return "", nil, false
	}
	rawAddress := path[1:closing]
	if len(rawAddress)+2 > 256 {
		return "", nil, false
	}
	address, ok := stripSMTPSourceRoute(rawAddress)
	if !ok || (address == "" && !strings.EqualFold(prefix, "FROM:")) || !validSMTPMailboxLengths(address) {
		return "", nil, false
	}
	params := make(map[string]string)
	for _, parameter := range strings.Fields(path[closing+1:]) {
		name, value, hasValue := strings.Cut(parameter, "=")
		if !hasValue || name == "" || !validSMTPParameterName(name) {
			return "", nil, false
		}
		name = strings.ToUpper(name)
		if _, exists := params[name]; exists {
			return "", nil, false
		}
		params[name] = value
	}
	if len(params) == 0 {
		params = nil
	}
	return address, params, true
}

func smtpPathClose(path string) int {
	quoted := false
	escaped := false
	for index := 1; index < len(path); index++ {
		character := path[index]
		if escaped {
			escaped = false
			continue
		}
		if quoted && character == '\\' {
			escaped = true
			continue
		}
		if character == '"' {
			quoted = !quoted
			continue
		}
		if character == '>' && !quoted {
			return index
		}
	}
	return -1
}

func stripSMTPSourceRoute(address string) (string, bool) {
	if !strings.HasPrefix(address, "@") {
		return address, true
	}
	quoted := false
	escaped := false
	bracketed := false
	for index := 0; index < len(address); index++ {
		character := address[index]
		if escaped {
			escaped = false
			continue
		}
		if quoted && character == '\\' {
			escaped = true
			continue
		}
		if character == '"' && !bracketed {
			quoted = !quoted
			continue
		}
		if quoted {
			continue
		}
		switch character {
		case '[':
			bracketed = true
		case ']':
			bracketed = false
		case ':':
			if validSMTPSourceRoute(address[:index]) && index+1 < len(address) {
				return address[index+1:], true
			}
			return "", false
		}
	}
	return "", false
}

func validSMTPSourceRoute(route string) bool {
	for _, hop := range strings.Split(route, ",") {
		if len(hop) < 2 || hop[0] != '@' || strings.ContainsAny(hop[1:], " \t<>") {
			return false
		}
	}
	return true
}

func validSMTPMailboxLengths(address string) bool {
	if len(address) > 254 {
		return false
	}
	separator := -1
	quoted := false
	escaped := false
	bracketed := false
	for index := 0; index < len(address); index++ {
		character := address[index]
		if escaped {
			escaped = false
			continue
		}
		if quoted && character == '\\' {
			escaped = true
			continue
		}
		if character == '"' && !bracketed {
			quoted = !quoted
			continue
		}
		if quoted {
			continue
		}
		switch character {
		case '[':
			bracketed = true
		case ']':
			bracketed = false
		case '@':
			separator = index
		}
	}
	if separator < 0 {
		return len(address) <= 64
	}
	return separator <= 64 && len(address)-separator-1 <= 255
}

func validSMTPParameterName(name string) bool {
	for _, character := range name {
		if (character < 'A' || character > 'Z') && (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

// readData reads the DATA payload up to the CRLF-terminated dot, undoing dot
// stuffing and enforcing the maximum message size.
func readData(reader *bufio.Reader) ([]byte, bool, error) {
	data := make([]byte, 0, 4096)
	tooLarge := false
	for {
		lineLimit := 3
		if !tooLarge {
			lineLimit = maxMessageBytes - len(data) + 3
		}
		line, lineTooLong, err := readDataLine(reader, lineLimit)
		if err != nil {
			return nil, tooLarge, err
		}
		if !lineTooLong && bytes.Equal(line, []byte(".\r\n")) {
			return data, tooLarge, nil
		}
		if tooLarge {
			continue
		}
		if lineTooLong {
			tooLarge = true
			data = nil
			continue
		}
		if bytes.HasPrefix(line, []byte(".")) && bytes.HasSuffix(line, []byte("\r\n")) {
			line = line[1:]
		}
		if len(data)+len(line) > maxMessageBytes {
			tooLarge = true
			data = nil
			continue
		}
		data = append(data, line...)
	}
}

func readDataLine(reader *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	line := make([]byte, 0, min(maxBytes, 4096))
	tooLong := false
	for {
		fragment, err := reader.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(fragment) > maxBytes {
				tooLong = true
				line = nil
			} else {
				line = append(line, fragment...)
			}
		}
		if err == nil {
			return line, tooLong, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, tooLong, err
		}
	}
}

func readLimitedLine(reader *bufio.Reader, maxBytes int) (string, error) {
	line := make([]byte, 0, min(maxBytes, 4096))
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(line)+len(fragment) > maxBytes {
			return "", errLineTooLong
		}
		line = append(line, fragment...)
		if err == nil {
			return string(line), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
}

func readLimitedAuthLine(reader *bufio.Reader, write func(string, ...any) error) (string, error) {
	line, err := readLimitedLine(reader, maxSMTPLineBytes)
	if errors.Is(err, errLineTooLong) {
		_ = write("500 5.5.2 authentication line too long")
	}
	return line, err
}

func messageFromAddresses(data []byte) ([]string, error) {
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	values := message.Header["From"]
	if len(values) != 1 {
		return nil, errors.New("message must contain exactly one From header")
	}
	addresses, err := mail.ParseAddressList(values[0])
	if err != nil {
		return nil, fmt.Errorf("invalid From header: %w", err)
	}
	if len(addresses) == 0 {
		return nil, errors.New("missing From address")
	}
	senderValues := message.Header["Sender"]
	if len(senderValues) > 1 {
		return nil, errors.New("message must not contain multiple Sender headers")
	}
	if len(senderValues) == 1 {
		if _, err := mail.ParseAddress(senderValues[0]); err != nil {
			return nil, fmt.Errorf("invalid Sender header: %w", err)
		}
	} else if len(addresses) > 1 {
		return nil, errors.New("multiple From addresses require a Sender header")
	}
	fromAddresses := make([]string, 0, len(addresses))
	for _, address := range addresses {
		fromAddresses = append(fromAddresses, address.Address)
	}
	return fromAddresses, nil
}

// cleanReason flattens whitespace in a processor reason for logging, returning
// the fallback when the reason is empty.
func cleanReason(reason, fallback string) string {
	reason = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(reason, "\r", " "), "\n", " "))
	if reason == "" {
		return fallback
	}
	return reason
}
