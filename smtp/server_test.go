package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mymail/auth"
	"mymail/dkim"
	"mymail/maildir"
	"mymail/plugins"
)

type folderProcessor struct {
	folder string
}

type countingProcessor struct {
	calls int
}

type mailboxProcessor struct {
	mailboxes  []string
	recipients []string
}

type failingProcessor struct {
	err error
}

type smtpTestSession struct {
	t      *testing.T
	conn   net.Conn
	reader *bufio.Reader
}

func startSMTPTestSession(t *testing.T, server *Server) *smtpTestSession {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	if err := clientConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	go server.handle(context.Background(), serverConn)
	session := &smtpTestSession{t: t, conn: clientConn, reader: bufio.NewReader(clientConn)}
	if greeting := session.readLine(); !strings.HasPrefix(greeting, "220 ") {
		t.Fatalf("SMTP greeting = %q", greeting)
	}
	return session
}

func (s *smtpTestSession) readLine() string {
	s.t.Helper()
	line, err := s.reader.ReadString('\n')
	if err != nil {
		s.t.Fatal(err)
	}
	return strings.TrimRight(line, "\r\n")
}

func (s *smtpTestSession) readReply() string {
	s.t.Helper()
	lines := s.readReplyLines()
	return lines[len(lines)-1]
}

func (s *smtpTestSession) readReplyLines() []string {
	s.t.Helper()
	lines := []string{s.readLine()}
	for len(lines[len(lines)-1]) > 3 && lines[len(lines)-1][3] == '-' {
		lines = append(lines, s.readLine())
	}
	return lines
}

func (s *smtpTestSession) writeLine(line string) {
	s.t.Helper()
	if _, err := io.WriteString(s.conn, line+"\r\n"); err != nil {
		s.t.Fatal(err)
	}
}

func startSMTPDataSession(t *testing.T) (*smtpTestSession, *maildir.Store) {
	t.Helper()
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(address string) (string, bool) {
			return "alice", strings.EqualFold(address, "alice@example.test")
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	session := startSMTPCommandSession(t, server)
	session.writeLine("MAIL FROM:<sender@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("MAIL response = %q", response)
	}
	session.writeLine("RCPT TO:<alice@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("RCPT response = %q", response)
	}
	session.writeLine("DATA")
	if response := session.readLine(); !strings.HasPrefix(response, "354 ") {
		t.Fatalf("DATA response = %q", response)
	}
	return session, store
}

func startSMTPCommandSession(t *testing.T, server *Server) *smtpTestSession {
	t.Helper()
	session := startSMTPTestSession(t, server)
	session.writeLine("EHLO client.example.test")
	if response := session.readReply(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("EHLO response = %q", response)
	}
	return session
}

func startRelayTestPeer(t *testing.T, capabilities []string) (net.Conn, <-chan string, <-chan error) {
	return startRelayTestPeerFor(t, capabilities, "sender@example.test", "recipient@remote.test")
}

func startRelayTestPeerFor(t *testing.T, capabilities []string, sender, recipient string) (net.Conn, <-chan string, <-chan error) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	if err := serverConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	mailCommand := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		defer serverConn.Close()
		reader := bufio.NewReader(serverConn)
		writeLine := func(line string) error {
			_, err := io.WriteString(serverConn, line+"\r\n")
			return err
		}
		readLine := func() (string, error) {
			line, err := reader.ReadString('\n')
			return strings.TrimRight(line, "\r\n"), err
		}
		fail := func(err error) {
			select {
			case mailCommand <- "":
			default:
			}
			done <- err
		}
		if err := writeLine("220 mx.remote.test ESMTP"); err != nil {
			fail(err)
			return
		}
		if command, err := readLine(); err != nil || command != "EHLO mail.example.test" {
			if err == nil {
				err = fmt.Errorf("command = %q, want EHLO mail.example.test", command)
			}
			fail(err)
			return
		}
		responseLines := append([]string{"mx.remote.test"}, capabilities...)
		for index, line := range responseLines {
			separator := "-"
			if index == len(responseLines)-1 {
				separator = " "
			}
			if err := writeLine("250" + separator + line); err != nil {
				fail(err)
				return
			}
		}
		mail, err := readLine()
		if err != nil {
			fail(err)
			return
		}
		mailCommand <- mail
		for _, exchange := range []struct{ command, response string }{
			{command: "MAIL", response: "250 sender ok"},
			{command: "RCPT TO:<" + recipient + ">", response: "250 recipient ok"},
			{command: "DATA", response: "354 continue"},
		} {
			if exchange.command == "MAIL" {
				if !strings.HasPrefix(mail, "MAIL FROM:<"+sender+">") {
					fail(fmt.Errorf("MAIL command = %q", mail))
					return
				}
			} else if command, err := readLine(); err != nil || command != exchange.command {
				if err == nil {
					err = fmt.Errorf("command = %q, want %q", command, exchange.command)
				}
				fail(err)
				return
			}
			if err := writeLine(exchange.response); err != nil {
				done <- err
				return
			}
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				done <- err
				return
			}
			if line == ".\r\n" {
				break
			}
		}
		if err := writeLine("250 queued"); err != nil {
			done <- err
			return
		}
		if command, err := readLine(); err != nil || command != "QUIT" {
			if err == nil {
				err = fmt.Errorf("command = %q, want QUIT", command)
			}
			done <- err
			return
		}
		done <- nil
	}()
	return clientConn, mailCommand, done
}

func TestRelayMXUsesImplicitMXFallback(t *testing.T) {
	var dialed string
	server := &Server{
		LookupMX: func(context.Context, string) ([]*net.MX, error) { return nil, nil },
		DialSMTP: func(_ context.Context, address string) (net.Conn, error) {
			dialed = address
			return nil, errors.New("test dial stop")
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := server.relayMX(context.Background(), "sender@example.test", "recipient@remote.test", []byte("body")); err == nil {
		t.Fatal("relayMX succeeded without an SMTP connection")
	}
	if dialed != "remote.test:25" {
		t.Fatalf("implicit MX dial = %q, want remote.test:25", dialed)
	}
}

func TestRelayMXUsesImplicitMXWhenMXLookupReportsNoRecords(t *testing.T) {
	var dialed string
	server := &Server{
		LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
			return nil, &net.DNSError{Err: "no such host", Name: domain, IsNotFound: true}
		},
		LookupIP: func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.IPv4(192, 0, 2, 1)}}, nil
		},
		DialSMTP: func(_ context.Context, address string) (net.Conn, error) {
			dialed = address
			return nil, errors.New("test dial stop")
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := server.relayMX(context.Background(), "sender@example.test", "recipient@remote.test", []byte("body")); err == nil {
		t.Fatal("relayMX succeeded without an SMTP connection")
	}
	if dialed != "remote.test:25" {
		t.Fatalf("implicit MX dial after empty MX lookup = %q, want remote.test:25", dialed)
	}
}

func TestRelayMXTreatsNullMXAndNXDOMAINAsPermanent(t *testing.T) {
	tests := []struct {
		name     string
		lookup   MXLookup
		lookupIP IPLookup
	}{
		{
			name: "null MX",
			lookup: func(context.Context, string) ([]*net.MX, error) {
				return []*net.MX{{Host: ".", Pref: 0}}, nil
			},
		},
		{
			name: "NXDOMAIN",
			lookup: func(_ context.Context, domain string) ([]*net.MX, error) {
				return nil, &net.DNSError{Err: "no such host", Name: domain, IsNotFound: true}
			},
			lookupIP: func(_ context.Context, domain string) ([]net.IPAddr, error) {
				return nil, &net.DNSError{Err: "no such host", Name: domain, IsNotFound: true}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dialed := false
			server := &Server{
				LookupMX: test.lookup,
				LookupIP: test.lookupIP,
				DialSMTP: func(context.Context, string) (net.Conn, error) {
					dialed = true
					return nil, errors.New("unexpected dial")
				},
				Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			err := server.relayMX(context.Background(), "sender@example.test", "recipient@remote.test", []byte("body"))
			var response smtpResponseError
			if !errors.As(err, &response) || response.Code != 556 {
				t.Fatalf("relayMX error = %v, want permanent SMTP 556", err)
			}
			if dialed {
				t.Fatal("relayMX dialed a host for a permanent domain failure")
			}
		})
	}
}

func TestRelaySMTPNegotiatesSizeAnd8BitMIME(t *testing.T) {
	data := []byte("Subject: size test\r\n\r\nbody \xff\r\n")
	connection, mailCommand, done := startRelayTestPeer(t, []string{"SIZE 4096", "8BITMIME"})
	_, _, _, err := relaySMTP(connection, "mail.example.test", "mx.remote.test", "sender@example.test", "recipient@remote.test", data, false, nil)
	_ = connection.Close()
	if err != nil {
		t.Fatalf("relaySMTP() error = %v", err)
	}
	if command := <-mailCommand; command != fmt.Sprintf("MAIL FROM:<sender@example.test> SIZE=%d BODY=8BITMIME", len(data)) {
		t.Fatalf("MAIL command = %q", command)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRelaySMTPRefusesUnsupported8BitAndPeerSizeLimit(t *testing.T) {
	for _, test := range []struct {
		name         string
		capabilities []string
		data         []byte
		code         int
	}{
		{name: "8BITMIME unsupported", capabilities: []string{"SIZE 4096"}, data: []byte("body \xff"), code: 554},
		{name: "peer SIZE exceeded", capabilities: []string{"SIZE 1", "8BITMIME"}, data: []byte("body"), code: 552},
	} {
		t.Run(test.name, func(t *testing.T) {
			connection, mailCommand, done := startRelayTestPeer(t, test.capabilities)
			_, _, _, err := relaySMTP(connection, "mail.example.test", "mx.remote.test", "sender@example.test", "recipient@remote.test", test.data, false, nil)
			_ = connection.Close()
			var response smtpResponseError
			if !errors.As(err, &response) || response.Code != test.code {
				t.Fatalf("relaySMTP() error = %v, want SMTP %d", err, test.code)
			}
			if command := <-mailCommand; command != "" {
				t.Fatalf("relaySMTP() sent MAIL before rejecting message: %q", command)
			}
			if err := <-done; err == nil {
				t.Fatal("peer unexpectedly completed SMTP exchange after client preflight rejection")
			}
		})
	}
}

func startSplitFailureSession(t *testing.T, failures map[string]error, recipients []string, sender string) (*smtpTestSession, *maildir.Store, *[]string) {
	t.Helper()
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var attempted []string
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(address string) (string, bool) {
			if strings.EqualFold(address, "sender@example.test") {
				return "sender", true
			}
			return "", false
		},
		LocalDomain: func(domain string) bool { return strings.EqualFold(domain, "example.test") },
		Authenticate: func(username, password string) bool {
			return username == "alice" && password == "secret"
		},
		SplitForward: func(_ context.Context, _, recipient string, _ []byte, _ func(context.Context, string, string, []byte) error) error {
			attempted = append(attempted, recipient)
			return failures[recipient]
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	session := startSMTPCommandSession(t, server)
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00secret"))
	session.writeLine("AUTH PLAIN " + credentials)
	if response := session.readLine(); !strings.HasPrefix(response, "235 ") {
		t.Fatalf("AUTH response = %q", response)
	}
	session.writeLine("MAIL FROM:<" + sender + ">")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("MAIL response = %q", response)
	}
	for _, recipient := range recipients {
		session.writeLine("RCPT TO:<" + recipient + ">")
		if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
			t.Fatalf("RCPT %s response = %q", recipient, response)
		}
	}
	session.writeLine("DATA")
	if response := session.readLine(); !strings.HasPrefix(response, "354 ") {
		t.Fatalf("DATA response = %q", response)
	}
	return session, store, &attempted
}

func TestSMTPPartialRelayFailureReturns250AndBounces(t *testing.T) {
	permanentFailure := smtpResponseError{Code: 550, Text: "5.1.1 user unknown"}
	session, store, attempted := startSplitFailureSession(t,
		map[string]error{"failed@remote.test": permanentFailure},
		[]string{"delivered@remote.test", "failed@remote.test"}, "sender@example.test")
	message := []byte("From: sender@example.test\r\nSubject: partial delivery\r\n\r\nbody\r\n.\r\n")
	if _, err := io.Copy(session.conn, bytes.NewReader(message)); err != nil {
		t.Fatal(err)
	}
	if response := session.readLine(); !strings.HasPrefix(response, "250 2.0.0 ") {
		t.Fatalf("DATA response = %q, want 250 for partial delivery", response)
	}
	if !slices.Equal(*attempted, []string{"delivered@remote.test", "failed@remote.test"}) {
		t.Fatalf("attempted recipients = %v", *attempted)
	}
	session.writeLine("NOOP")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("NOOP response = %q", response)
	}
	bounces, err := store.List("sender")
	if err != nil {
		t.Fatal(err)
	}
	if len(bounces) != 1 {
		t.Fatalf("sender mailbox messages = %d, want one DSN", len(bounces))
	}
	bounce, err := store.Read(bounces[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"Return-Path: <>\r\n",
		"multipart/report; report-type=delivery-status",
		"Final-Recipient: rfc822; failed@remote.test",
		"Action: failed",
		"Status: 5.1.1",
		"Diagnostic-Code: smtp; 550 5.1.1 user unknown",
		"Content-Type: text/rfc822-headers",
	} {
		if !bytes.Contains(bounce, []byte(expected)) {
			t.Fatalf("DSN missing %q: %s", expected, bounce)
		}
	}
}

func TestSMTPAllPermanentRelayFailuresReturn554(t *testing.T) {
	permanentFailure := smtpResponseError{Code: 550, Text: "5.1.1 user unknown"}
	session, _, attempted := startSplitFailureSession(t,
		map[string]error{"failed1@remote.test": permanentFailure, "failed2@remote.test": permanentFailure},
		[]string{"failed1@remote.test", "failed2@remote.test"}, "sender@example.test")
	if _, err := io.WriteString(session.conn, "From: sender@example.test\r\n\r\nbody\r\n.\r\n"); err != nil {
		t.Fatal(err)
	}
	if response := session.readLine(); !strings.HasPrefix(response, "554 5.4.0 ") {
		t.Fatalf("DATA response = %q, want permanent 554", response)
	}
	if !slices.Equal(*attempted, []string{"failed1@remote.test", "failed2@remote.test"}) {
		t.Fatalf("attempted recipients = %v", *attempted)
	}
}

func TestSMTPTemporaryRelayFailureReturns451(t *testing.T) {
	session, _, attempted := startSplitFailureSession(t,
		map[string]error{"temporary@remote.test": errors.New("connection timed out")},
		[]string{"temporary@remote.test"}, "sender@example.test")
	if _, err := io.WriteString(session.conn, "From: sender@example.test\r\n\r\nbody\r\n.\r\n"); err != nil {
		t.Fatal(err)
	}
	if response := session.readLine(); !strings.HasPrefix(response, "451 4.4.0 ") {
		t.Fatalf("DATA response = %q, want temporary 451", response)
	}
	if !slices.Equal(*attempted, []string{"temporary@remote.test"}) {
		t.Fatalf("attempted recipients = %v", *attempted)
	}
}

func TestSendBounceUsesNullReversePathForExternalSender(t *testing.T) {
	connection, mailCommand, done := startRelayTestPeerFor(t, nil, "", "sender@remote.test")
	server := &Server{
		Hostname: "mail.example.test",
		Resolve:  func(string) (string, bool) { return "", false },
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mx.remote.test", Pref: 10}}, nil
		},
		DialSMTP: func(context.Context, string) (net.Conn, error) { return connection, nil },
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	server.sendBounce(context.Background(), "sender@remote.test", []byte("Subject: original\r\n\r\nbody\r\n"), []recipientFailure{{Recipient: "failed@remote.test", Code: 550, Status: "5.1.1", Text: "unknown", Permanent: true}})
	if command := <-mailCommand; command != "MAIL FROM:<>" {
		t.Fatalf("bounce envelope command = %q, want MAIL FROM:<>", command)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSendBounceDoesNotBounceNullSender(t *testing.T) {
	lookupCalled := false
	server := &Server{
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			lookupCalled = true
			return nil, errors.New("unexpected lookup")
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	server.sendBounce(context.Background(), "", []byte("Subject: original\r\n\r\nbody\r\n"), []recipientFailure{{Recipient: "failed@remote.test"}})
	if lookupCalled {
		t.Fatal("sendBounce attempted delivery for a null sender")
	}
}

func TestSMTPEnhancedStatusCodesAndVRFY(t *testing.T) {
	server := &Server{Hostname: "mail.example.test", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	session := startSMTPTestSession(t, server)
	session.writeLine("EHLO client.example.test")
	capabilities := session.readReplyLines()
	if !slices.Contains(capabilities, "250-ENHANCEDSTATUSCODES") {
		t.Fatalf("EHLO capabilities = %#v, want ENHANCEDSTATUSCODES", capabilities)
	}
	session.writeLine("VRFY alice@example.test")
	if response := session.readLine(); !strings.HasPrefix(response, "252 2.5.0 ") {
		t.Fatalf("VRFY response = %q, want 252 2.5.0", response)
	}
}

func TestSMTPHELOResetsTransactionAndRequiresDomain(t *testing.T) {
	server := &Server{
		Hostname: "mail.example.test",
		Resolve:  func(address string) (string, bool) { return "alice", address == "alice@example.test" },
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	session := startSMTPCommandSession(t, server)
	session.writeLine("MAIL FROM:<sender@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("MAIL response = %q", response)
	}
	session.writeLine("HELO next.example.test")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("HELO response = %q", response)
	}
	session.writeLine("RCPT TO:<alice@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "503 5.5.1 ") {
		t.Fatalf("RCPT after HELO response = %q, want 503", response)
	}
	for _, command := range []string{"HELO", "EHLO"} {
		session.writeLine(command)
		if response := session.readLine(); !strings.HasPrefix(response, "501 5.5.4 ") {
			t.Fatalf("%s without a domain response = %q, want 501", command, response)
		}
	}
}

func TestSMTPRejectsNestedMAILAndValidatesParameters(t *testing.T) {
	server := &Server{
		Hostname: "mail.example.test",
		Resolve:  func(address string) (string, bool) { return "alice", address == "alice@example.test" },
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	session := startSMTPCommandSession(t, server)
	session.writeLine("MAIL FROM:<sender@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("MAIL response = %q", response)
	}
	session.writeLine("MAIL FROM:<other@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "503 5.5.1 ") {
		t.Fatalf("nested MAIL response = %q, want 503", response)
	}
	session.writeLine("RCPT TO:<alice@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("RCPT after nested MAIL response = %q", response)
	}
	session.writeLine("RSET")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("RSET response = %q", response)
	}
	for _, test := range []struct {
		argument string
		prefix   string
	}{
		{argument: "FROM:<sender@example.test> SIZE=999999999", prefix: "552 5.3.4 "},
		{argument: "FROM:<sender@example.test> BODY=7BIT", prefix: "250 "},
		{argument: "FROM:<sender@example.test> FOO=1", prefix: "555 5.5.4 "},
		{argument: "FROM:<sender@example.test> BODY=8BIT", prefix: "555 5.5.4 "},
	} {
		session.writeLine("MAIL " + test.argument)
		if response := session.readLine(); !strings.HasPrefix(response, test.prefix) {
			t.Fatalf("MAIL %s response = %q, want prefix %q", test.argument, response, test.prefix)
		}
		session.writeLine("RSET")
		if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
			t.Fatalf("RSET response = %q", response)
		}
	}
	session.writeLine("MAIL FROM:<sender@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("MAIL response = %q", response)
	}
	session.writeLine("RCPT TO:<alice@example.test> FOO=1")
	if response := session.readLine(); !strings.HasPrefix(response, "555 5.5.4 ") {
		t.Fatalf("RCPT with unknown parameter response = %q, want 555", response)
	}
	session.writeLine("RCPT TO:<@route.example.test:alice@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("source-routed RCPT response = %q, want 250", response)
	}
	session.writeLine("RCPT TO:<" + strings.Repeat("a", 255) + ">")
	if response := session.readLine(); !strings.HasPrefix(response, "501 5.5.4 ") {
		t.Fatalf("overlong RCPT response = %q, want 501", response)
	}
}

func TestSMTPBarePostmasterUsesHostnameAddress(t *testing.T) {
	var resolved string
	server := &Server{
		Hostname: "mail.example.test",
		Resolve: func(address string) (string, bool) {
			resolved = address
			return "postmaster", address == "postmaster@mail.example.test"
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	session := startSMTPCommandSession(t, server)
	session.writeLine("MAIL FROM:<sender@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("MAIL response = %q", response)
	}
	session.writeLine("RCPT TO:<postmaster>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("bare postmaster response = %q, want 250", response)
	}
	if resolved != "postmaster@mail.example.test" {
		t.Fatalf("resolved postmaster address = %q", resolved)
	}
}

func TestSMTPRecipientLimit(t *testing.T) {
	server := &Server{
		Hostname: "mail.example.test",
		Resolve:  func(string) (string, bool) { return "alice", true },
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	session := startSMTPCommandSession(t, server)
	session.writeLine("MAIL FROM:<sender@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("MAIL response = %q", response)
	}
	for range 100 {
		session.writeLine("RCPT TO:<alice@example.test>")
		if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
			t.Fatalf("recipient response before limit = %q", response)
		}
	}
	session.writeLine("RCPT TO:<alice@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "452 4.5.3 ") {
		t.Fatalf("101st recipient response = %q, want 452 4.5.3", response)
	}
}

func TestSMTPAUTHResponseSyntaxAndAuthorizationIdentity(t *testing.T) {
	server := &Server{
		Hostname: "mail.example.test",
		Authenticate: func(username, password string) bool {
			return username == "alice" && password == "secret"
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	tests := []struct {
		name              string
		command           string
		continuation      string
		continuationReply string
		finalReply        string
	}{
		{name: "empty initial response", command: "AUTH PLAIN =", finalReply: "501 5.5.2 "},
		{name: "initial cancellation", command: "AUTH PLAIN *", finalReply: "501 5.0.0 "},
		{name: "continuation cancellation", command: "AUTH PLAIN", continuation: "*", continuationReply: "334", finalReply: "501 5.0.0 "},
		{name: "invalid base64", command: "AUTH PLAIN !", finalReply: "501 5.5.2 "},
		{name: "mismatched authzid", command: "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("other\x00alice\x00secret")), finalReply: "535 5.7.8 authorization identity mismatch"},
		{name: "matching authzid", command: "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("alice\x00alice\x00secret")), finalReply: "235 "},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			session := startSMTPCommandSession(t, server)
			session.writeLine(test.command)
			if test.continuation != "" {
				if response := session.readLine(); !strings.HasPrefix(response, test.continuationReply) {
					t.Fatalf("AUTH continuation response = %q, want %q", response, test.continuationReply)
				}
				session.writeLine(test.continuation)
			}
			if response := session.readLine(); !strings.HasPrefix(response, test.finalReply) {
				t.Fatalf("AUTH response = %q, want prefix %q", response, test.finalReply)
			}
		})
	}

	t.Run("LOGIN invalid base64", func(t *testing.T) {
		session := startSMTPCommandSession(t, server)
		session.writeLine("AUTH LOGIN")
		if response := session.readLine(); !strings.HasPrefix(response, "334 ") {
			t.Fatalf("LOGIN challenge = %q", response)
		}
		session.writeLine("!")
		if response := session.readLine(); !strings.HasPrefix(response, "501 5.5.2 ") {
			t.Fatalf("invalid LOGIN response = %q, want 501 5.5.2", response)
		}
	})
	t.Run("LOGIN cancellation", func(t *testing.T) {
		session := startSMTPCommandSession(t, server)
		session.writeLine("AUTH LOGIN")
		if response := session.readLine(); !strings.HasPrefix(response, "334 ") {
			t.Fatalf("LOGIN challenge = %q", response)
		}
		session.writeLine("*")
		if response := session.readLine(); !strings.HasPrefix(response, "501 5.0.0 ") {
			t.Fatalf("LOGIN cancellation response = %q, want 501 5.0.0", response)
		}
	})
}

func TestSMTPDataRequiresCRLFTerminatorAndUnstuffsDots(t *testing.T) {
	session, store := startSMTPDataSession(t)
	message := []byte("Subject: dot test\r\n\r\nbody\n.\n..dot\r\n.dotline\r\n.\r\n")
	writeDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(session.conn, bytes.NewReader(message))
		writeDone <- err
	}()
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("DATA completion response = %q", response)
	}
	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("stored messages = %d, want 1", len(messages))
	}
	stored, err := os.ReadFile(messages[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := bytes.Cut(stored, []byte("\r\n\r\n"))
	if !ok {
		t.Fatalf("stored message has no header/body separator: %q", stored)
	}
	wantBody := []byte("body\r\n.\r\n.dot\r\ndotline\r\n")
	if !bytes.Equal(body, wantBody) {
		t.Fatalf("stored body = %q, want %q", body, wantBody)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
}

func TestSMTPAddsTraceHeadersAndReplacesReturnPath(t *testing.T) {
	session, store := startSMTPDataSession(t)
	message := []byte("Return-Path: <spoof@example.test>\r\nSubject: trace test\r\n\r\nbody\r\n.\r\n")
	if _, err := io.Copy(session.conn, bytes.NewReader(message)); err != nil {
		t.Fatal(err)
	}
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("DATA completion response = %q", response)
	}
	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("stored messages = %d, want 1", len(messages))
	}
	stored, err := os.ReadFile(messages[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(stored, []byte("Return-Path: <sender@example.test>\r\nReceived: from client.example.test ")) {
		t.Fatalf("stored headers do not begin with Return-Path and Received: %q", stored)
	}
	if !bytes.Contains(stored, []byte(" with ESMTP; ")) {
		t.Fatalf("Received header does not identify ESMTP: %q", stored)
	}
	if got := bytes.Count(stored, []byte("Return-Path:")); got != 1 {
		t.Fatalf("Return-Path header count = %d, want 1", got)
	}
}

func TestReceivedHeaderUsesRFC3848ProtocolNames(t *testing.T) {
	tests := []struct {
		name          string
		tls           bool
		authenticated bool
		protocol      string
	}{
		{name: "cleartext", protocol: "ESMTP"},
		{name: "encrypted", tls: true, protocol: "ESMTPS"},
		{name: "authenticated", authenticated: true, protocol: "ESMTPA"},
		{name: "encrypted and authenticated", tls: true, authenticated: true, protocol: "ESMTPSA"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			header := receivedHeader("mail.example.test", "192.0.2.1:25", "client.example.test", true, test.tls, test.authenticated)
			if !bytes.Contains(header, []byte(" with "+test.protocol+"; ")) {
				t.Fatalf("Received header = %q, want protocol %s", header, test.protocol)
			}
		})
	}
}

func TestSMTPRejectsReceivedHopLimit(t *testing.T) {
	session, store := startSMTPDataSession(t)
	var message strings.Builder
	for range 100 {
		message.WriteString("Received: from relay.example.test\r\n")
	}
	message.WriteString("Subject: loop test\r\n\r\nbody\r\n.\r\n")
	if _, err := io.WriteString(session.conn, message.String()); err != nil {
		t.Fatal(err)
	}
	if response := session.readLine(); !strings.HasPrefix(response, "554 5.4.6 ") {
		t.Fatalf("DATA completion response = %q, want 554 5.4.6", response)
	}
	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 0 {
		t.Fatalf("stored messages = %d, want 0", len(messages))
	}
}

func TestSMTPOversizedDataDrainsAndKeepsSessionOpen(t *testing.T) {
	session, _ := startSMTPDataSession(t)
	if err := session.conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	prefix := []byte("Subject: oversized test\r\n\r\n")
	suffix := []byte("\r\n.\r\n")
	message := make([]byte, len(prefix)+maxMessageBytes+1+len(suffix))
	copy(message, prefix)
	for index := len(prefix); index < len(message)-len(suffix); index++ {
		message[index] = 'x'
	}
	copy(message[len(message)-len(suffix):], suffix)
	writeDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(session.conn, bytes.NewReader(message))
		writeDone <- err
	}()
	if response := session.readLine(); !strings.HasPrefix(response, "552 5.3.4 ") {
		t.Fatalf("DATA completion response = %q, want 552 5.3.4", response)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	session.writeLine("RSET")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("RSET response after oversized DATA = %q, want 250", response)
	}
}

func (s *smtpTestSession) authenticateAlice() {
	s.t.Helper()
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00alice@example.test\x00secret"))
	s.writeLine("AUTH PLAIN " + credentials)
	if response := s.readLine(); !strings.HasPrefix(response, "235 ") {
		s.t.Fatalf("AUTH response = %q, want 235", response)
	}
}

func TestDeliverLocalStoresMailAndRejectsUnknownMailbox(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	splitCalls := 0
	server := &Server{
		Store: store,
		Resolve: func(address string) (string, bool) {
			return "alice", strings.EqualFold(address, "alice@example.test")
		},
		SplitForward: func(context.Context, string, string, []byte, func(context.Context, string, string, []byte) error) error {
			splitCalls++
			return nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	data := []byte("Subject: split delivery\r\n\r\nbody")
	if err := server.DeliverLocal(context.Background(), "sender@example.test", "alice@example.test", data); err != nil {
		t.Fatal(err)
	}
	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("stored messages = %d, want 1", len(messages))
	}
	if splitCalls != 0 {
		t.Fatalf("SplitForward called %d times for local delivery, want 0", splitCalls)
	}
	if err := server.DeliverLocal(context.Background(), "sender@example.test", "missing@example.test", data); err == nil {
		t.Fatal("DeliverLocal() for unknown mailbox succeeded, want error")
	}
}

func TestRelayBypassesSplitForward(t *testing.T) {
	splitCalls := 0
	server := &Server{
		Hostname: "mail.example.test",
		SplitForward: func(context.Context, string, string, []byte, func(context.Context, string, string, []byte) error) error {
			splitCalls++
			return nil
		},
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return nil, fmt.Errorf("MX lookup unavailable")
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	err := server.Relay(context.Background(), "sender@example.test", "recipient@example.test", []byte("message"))
	if err == nil {
		t.Fatal("Relay() succeeded with failing MX lookup, want error")
	}
	if splitCalls != 0 {
		t.Fatalf("SplitForward called %d times, want 0", splitCalls)
	}
}

func TestSMTPAuthenticatedSenderPolicy(t *testing.T) {
	server := &Server{
		Authenticate: func(username, password string) bool {
			return username == "alice@example.test" && password == "secret"
		},
		SenderAllowed: func(_ context.Context, username, address string) (bool, error) {
			return username == "alice@example.test" && address == "alice@example.test", nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	session := startSMTPTestSession(t, server)
	session.authenticateAlice()

	session.writeLine("MAIL FROM:<bob@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "553 5.7.1 ") {
		t.Fatalf("unowned MAIL FROM response = %q, want 553", response)
	}
	session.writeLine("MAIL FROM:<alice@example.test>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("owned MAIL FROM response = %q, want 250", response)
	}
	session.writeLine("RSET")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("RSET response = %q, want 250", response)
	}
	session.writeLine("MAIL FROM:<>")
	if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("null MAIL FROM response = %q, want 250", response)
	}
}

func TestSMTPAuthenticatedMessageFromPolicy(t *testing.T) {
	for _, test := range []struct {
		name         string
		fromHeader   string
		senderHeader string
		wantCode     string
	}{
		{name: "owned", fromHeader: "From: Alice <alice@example.test>", wantCode: "250"},
		{name: "unowned address", fromHeader: "From: bob@example.test", wantCode: "550"},
		{name: "unowned second address", fromHeader: "From: alice@example.test, bob@example.test", senderHeader: "Sender: alice@example.test", wantCode: "550"},
		{name: "malformed address", fromHeader: "From: not an address <", wantCode: "554"},
		{name: "missing header", wantCode: "554"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := maildir.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			server := &Server{
				Store: store,
				Resolve: func(address string) (string, bool) {
					return "recipient", address == "recipient@example.test"
				},
				Authenticate: func(username, password string) bool {
					return username == "alice@example.test" && password == "secret"
				},
				SenderAllowed: func(_ context.Context, username, address string) (bool, error) {
					return username == "alice@example.test" && strings.EqualFold(address, "alice@example.test"), nil
				},
				Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			session := startSMTPTestSession(t, server)
			session.authenticateAlice()
			session.writeLine("MAIL FROM:<alice@example.test>")
			if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
				t.Fatalf("MAIL response = %q", response)
			}
			session.writeLine("RCPT TO:<recipient@example.test>")
			if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
				t.Fatalf("RCPT response = %q", response)
			}
			session.writeLine("DATA")
			if response := session.readLine(); !strings.HasPrefix(response, "354 ") {
				t.Fatalf("DATA response = %q", response)
			}
			message := "Subject: policy test\r\n"
			if test.fromHeader != "" {
				message = test.fromHeader + "\r\n" + message
			}
			if test.senderHeader != "" {
				message = strings.Replace(message, "Subject:", test.senderHeader+"\r\nSubject:", 1)
			}
			if _, err := io.WriteString(session.conn, message+"\r\nbody\r\n.\r\n"); err != nil {
				t.Fatal(err)
			}
			if response := session.readLine(); !strings.HasPrefix(response, test.wantCode+" ") {
				t.Fatalf("DATA completion response = %q, want %s", response, test.wantCode)
			}
		})
	}
}

func TestSMTPRejectsSecondOrMidTransactionAUTH(t *testing.T) {
	t.Run("second AUTH", func(t *testing.T) {
		server := &Server{
			Authenticate: func(username, password string) bool {
				return username == "alice@example.test" && password == "secret"
			},
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		session := startSMTPTestSession(t, server)
		session.authenticateAlice()
		credentials := base64.StdEncoding.EncodeToString([]byte("\x00alice@example.test\x00secret"))
		session.writeLine("AUTH PLAIN " + credentials)
		if response := session.readLine(); !strings.HasPrefix(response, "503 ") {
			t.Fatalf("second AUTH response = %q, want 503", response)
		}
	})
	t.Run("AUTH after MAIL", func(t *testing.T) {
		server := &Server{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
		session := startSMTPTestSession(t, server)
		session.writeLine("MAIL FROM:<sender@example.test>")
		if response := session.readLine(); !strings.HasPrefix(response, "250 ") {
			t.Fatalf("MAIL response = %q", response)
		}
		session.writeLine("AUTH PLAIN")
		if response := session.readLine(); !strings.HasPrefix(response, "503 ") {
			t.Fatalf("AUTH during transaction response = %q, want 503", response)
		}
	})
}

func TestSMTPClosesAfterOverlongCommand(t *testing.T) {
	server := &Server{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	session := startSMTPTestSession(t, server)
	writeDone := make(chan error, 1)
	go func() {
		_, err := io.WriteString(session.conn, strings.Repeat("X", maxSMTPLineBytes+1)+"\r\n")
		writeDone <- err
	}()
	if response := session.readLine(); !strings.HasPrefix(response, "500 ") {
		t.Fatalf("overlong command response = %q, want 500", response)
	}
	_ = <-writeDone
	if _, err := session.reader.ReadString('\n'); err == nil {
		t.Fatal("connection remained open after an overlong command")
	}
}

func TestReadDataStopsAtOversizedUnterminatedLine(t *testing.T) {
	reader := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", maxMessageBytes+4)), 4096)
	if _, _, err := readData(reader); err == nil {
		t.Fatal("readData accepted an overlong unterminated line")
	}
}

func TestDialSMTPRelayNetwork(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_ = connection.Close()
		}
	}()

	for _, network := range []string{"tcp4", ""} {
		server := &Server{RelayNetwork: network}
		connection, err := server.dialSMTP(context.Background(), listener.Addr().String())
		if err != nil {
			t.Errorf("dialSMTP(%q) error = %v, want successful IPv4 connection", network, err)
			continue
		}
		_ = connection.Close()
	}

	server := &Server{RelayNetwork: "tcp6"}
	connection, err := server.dialSMTP(context.Background(), listener.Addr().String())
	if err == nil {
		_ = connection.Close()
		t.Fatal("dialSMTP(tcp6) unexpectedly connected to an IPv4 listener")
	}
}

func TestSignDKIMReturnsSignedOrError(t *testing.T) {
	original := []byte("Subject: test\r\n\r\nbody")
	signed := []byte("DKIM-Signature: test\r\nSubject: test\r\n\r\nbody")
	server := &Server{
		DKIMSigner: func([]byte) ([]byte, error) { return signed, nil },
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	got, err := server.SignDKIM("sender@example.test", []string{"recipient@remote.test"}, original)
	if err != nil {
		t.Fatalf("SignDKIM() error = %v", err)
	}
	if !bytes.Equal(got, signed) {
		t.Fatalf("SignDKIM() = %q, want signed message %q", got, signed)
	}
	signingErr := fmt.Errorf("signing failed")
	server.DKIMSigner = func([]byte) ([]byte, error) { return nil, signingErr }
	if got, err := server.SignDKIM("sender@example.test", []string{"recipient@remote.test"}, original); !errors.Is(err, signingErr) || got != nil {
		t.Fatalf("SignDKIM() after signer error = (%q, %v), want (nil, %v)", got, err, signingErr)
	}
	server.DKIMSigner = nil
	if got, err := server.SignDKIM("sender@example.test", []string{"recipient@remote.test"}, original); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("SignDKIM() without signer = %q, want original message %q", got, original)
	}
}

func TestMessageFromAddressesValidatesOriginatorFields(t *testing.T) {
	tests := []struct {
		name      string
		message   string
		wantCount int
		wantErr   bool
	}{
		{
			name:      "single address",
			message:   "From: alice@example.test\r\n\r\nbody",
			wantCount: 1,
		},
		{
			name:      "multiple addresses with Sender",
			message:   "From: Alice <alice@example.test>, Bob <bob@example.test>\r\nSender: owner@example.test\r\n\r\nbody",
			wantCount: 2,
		},
		{
			name:    "multiple addresses without Sender",
			message: "From: alice@example.test, bob@example.test\r\n\r\nbody",
			wantErr: true,
		},
		{
			name:    "multiple From fields",
			message: "From: alice@example.test\r\nFrom: bob@example.test\r\n\r\nbody",
			wantErr: true,
		},
		{
			name:    "multiple Sender fields",
			message: "From: alice@example.test, bob@example.test\r\nSender: owner@example.test\r\nSender: other@example.test\r\n\r\nbody",
			wantErr: true,
		},
		{
			name:    "multiple Sender addresses",
			message: "From: alice@example.test, bob@example.test\r\nSender: owner@example.test, other@example.test\r\n\r\nbody",
			wantErr: true,
		},
		{
			name:    "missing From",
			message: "Subject: no originator\r\n\r\nbody",
			wantErr: true,
		},
		{
			name:    "invalid From",
			message: "From: not-an-address\r\n\r\nbody",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addresses, err := messageFromAddresses([]byte(tt.message))
			if (err != nil) != tt.wantErr {
				t.Fatalf("messageFromAddresses() error = %v, wantErr %t", err, tt.wantErr)
			}
			if err == nil && len(addresses) != tt.wantCount {
				t.Fatalf("messageFromAddresses() returned %d addresses, want %d: %v", len(addresses), tt.wantCount, addresses)
			}
		})
	}
}

func TestSMTPDKIMSigningFailureFailsClosed(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure("alice"); err != nil {
		t.Fatal(err)
	}
	mailbox, err := store.MailboxPath("alice")
	if err != nil {
		t.Fatal(err)
	}
	var relayDialed atomic.Bool
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(address string) (string, bool) {
			return "alice", address == "alice@example.test"
		},
		LocalDomain: func(domain string) bool { return domain == "example.test" },
		Authenticate: func(username, password string) bool {
			return username == "alice@example.test" && password == "secret"
		},
		SenderAllowed: func(context.Context, string, string) (bool, error) { return true, nil },
		DKIMSigner:    func([]byte) ([]byte, error) { return nil, errors.New("missing signing key") },
		DialSMTP: func(context.Context, string) (net.Conn, error) {
			relayDialed.Store(true)
			return nil, errors.New("relay should not be dialed")
		},
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mx.remote.test", Pref: 10}}, nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	session := startSMTPTestSession(t, server)
	readReply := func() string {
		t.Helper()
		line := session.readLine()
		for len(line) > 3 && line[3] == '-' {
			line = session.readLine()
		}
		return line
	}
	session.writeLine("EHLO localhost")
	if got := readReply(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("EHLO response = %q", got)
	}
	session.authenticateAlice()
	session.writeLine("MAIL FROM:<alice@example.test>")
	if got := readReply(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	session.writeLine("RCPT TO:<alice@example.test>")
	if got := readReply(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("local RCPT response = %q", got)
	}
	session.writeLine("RCPT TO:<bob@remote.test>")
	if got := readReply(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("remote RCPT response = %q", got)
	}
	session.writeLine("DATA")
	if got := readReply(); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("DATA response = %q", got)
	}
	if _, err := io.WriteString(session.conn, "From: alice@example.test\r\nSubject: fail closed\r\n\r\nbody\r\n.\r\n"); err != nil {
		t.Fatal(err)
	}
	if got := readReply(); got != "451 4.7.0 DKIM signing failed" {
		t.Fatalf("DATA completion response = %q, want temporary DKIM failure", got)
	}
	if relayDialed.Load() {
		t.Fatal("relay was dialed despite DKIM signing failure")
	}
	entries, err := os.ReadDir(filepath.Join(mailbox, "new"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("local mailbox received %d messages after DKIM failure", len(entries))
	}
}

func TestSMTPAuthenticatedDataRejectsInvalidOriginator(t *testing.T) {
	for _, tt := range []struct {
		name    string
		message string
		want    string
	}{
		{
			name:    "multiple From fields",
			message: "From: alice@example.test\r\nFrom: other@example.test\r\n\r\nbody\r\n.\r\n",
			want:    "554 5.6.0 ",
		},
		{
			name:    "multiple addresses without Sender",
			message: "From: alice@example.test, other@example.test\r\n\r\nbody\r\n.\r\n",
			want:    "554 5.6.0 ",
		},
		{
			name:    "missing From",
			message: "Subject: missing originator\r\n\r\nbody\r\n.\r\n",
			want:    "554 5.6.0 ",
		},
		{
			name:    "multiple addresses with Sender",
			message: "From: alice@example.test, other@example.test\r\nSender: alice@example.test\r\n\r\nbody\r\n.\r\n",
			want:    "250 2.0.0 ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store, err := maildir.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Ensure("alice"); err != nil {
				t.Fatal(err)
			}
			server := &Server{
				Store: store,
				Resolve: func(address string) (string, bool) {
					return "alice", address == "alice@example.test"
				},
				LocalDomain:  func(string) bool { return true },
				Authenticate: func(_, _ string) bool { return true },
				SenderAllowed: func(context.Context, string, string) (bool, error) {
					return true, nil
				},
				Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			session := startSMTPTestSession(t, server)
			readReply := func() string {
				t.Helper()
				line := session.readLine()
				for len(line) > 3 && line[3] == '-' {
					line = session.readLine()
				}
				return line
			}
			session.writeLine("EHLO localhost")
			if got := readReply(); !strings.HasPrefix(got, "250 ") {
				t.Fatalf("EHLO response = %q", got)
			}
			session.authenticateAlice()
			session.writeLine("MAIL FROM:<alice@example.test>")
			if got := readReply(); !strings.HasPrefix(got, "250 ") {
				t.Fatalf("MAIL response = %q", got)
			}
			session.writeLine("RCPT TO:<alice@example.test>")
			if got := readReply(); !strings.HasPrefix(got, "250 ") {
				t.Fatalf("RCPT response = %q", got)
			}
			session.writeLine("DATA")
			if got := readReply(); !strings.HasPrefix(got, "354 ") {
				t.Fatalf("DATA response = %q", got)
			}
			if _, err := io.WriteString(session.conn, tt.message); err != nil {
				t.Fatal(err)
			}
			if got := readReply(); !strings.HasPrefix(got, tt.want) {
				t.Fatalf("DATA completion response = %q, want prefix %q", got, tt.want)
			}
		})
	}
}

func TestDeliverProcessedSignsOnceForMultipleForwardRecipients(t *testing.T) {
	var signCalls atomic.Int32
	var forwarded []string
	var forwardedData [][]byte
	server := &Server{
		DKIMSigner: func(data []byte) ([]byte, error) {
			signCalls.Add(1)
			return append([]byte("DKIM-Signature: signed\r\n"), data...), nil
		},
		SplitForward: func(_ context.Context, _, recipient string, data []byte, _ func(context.Context, string, string, []byte) error) error {
			forwarded = append(forwarded, recipient)
			forwardedData = append(forwardedData, append([]byte(nil), data...))
			return nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	tx := transaction{from: "alice@example.test", forward: []string{"bob@remote.test", "carol@remote.test"}}
	if _, err := server.deliverProcessed(context.Background(), tx, nil, []byte("From: alice@example.test\r\n\r\nbody")); err != nil {
		t.Fatalf("deliverProcessed: %v", err)
	}
	if got := signCalls.Load(); got != 1 {
		t.Fatalf("DKIM signer called %d times, want once", got)
	}
	if len(forwarded) != 2 || forwarded[0] != "bob@remote.test" || forwarded[1] != "carol@remote.test" {
		t.Fatalf("forwarded recipients = %v, want both recipients", forwarded)
	}
	if len(forwardedData) != 2 || !bytes.Equal(forwardedData[0], forwardedData[1]) || !bytes.HasPrefix(forwardedData[0], []byte("DKIM-Signature: signed\r\n")) {
		t.Fatalf("forwarded data is not the same pre-signed message: %q", forwardedData)
	}
}

func TestRelayDoesNotSignDKIM(t *testing.T) {
	var relayLogs bytes.Buffer
	relayServer, relayClient := net.Pipe()
	defer relayClient.Close()
	if err := relayServer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	relayedData := make(chan string, 1)
	relayErrors := make(chan error, 1)
	go func() {
		defer relayServer.Close()
		reader := bufio.NewReader(relayServer)
		writeLine := func(line string) error {
			_, err := io.WriteString(relayServer, line+"\r\n")
			return err
		}
		readExpected := func(want string) error {
			line, err := reader.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.TrimRight(line, "\r\n") != want {
				return fmt.Errorf("SMTP command = %q, want %q", strings.TrimRight(line, "\r\n"), want)
			}
			return nil
		}
		if err := writeLine("220 mx.remote.test ESMTP"); err != nil {
			relayErrors <- err
			return
		}
		for _, exchange := range []struct{ command, response string }{
			{"EHLO mail.example.test", "250 mx.remote.test"},
			{"MAIL FROM:<sender@example.test>", "250 sender ok"},
			{"RCPT TO:<recipient@remote.test>", "250 recipient ok"},
			{"DATA", "354 continue"},
		} {
			if err := readExpected(exchange.command); err != nil {
				relayErrors <- err
				return
			}
			if err := writeLine(exchange.response); err != nil {
				relayErrors <- err
				return
			}
		}
		var data strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				relayErrors <- err
				return
			}
			if line == ".\r\n" {
				break
			}
			data.WriteString(line)
		}
		if err := writeLine("250 2.6.0 <queue-id@example.test> Queued mail for delivery"); err != nil {
			relayErrors <- err
			return
		}
		if err := readExpected("QUIT"); err != nil {
			relayErrors <- err
			return
		}
		relayedData <- data.String()
		relayErrors <- nil
	}()

	signerCalls := 0
	server := &Server{
		Hostname: "mail.example.test",
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mx.remote.test", Pref: 10}}, nil
		},
		DialSMTP: func(context.Context, string) (net.Conn, error) { return relayClient, nil },
		DKIMSigner: func(data []byte) ([]byte, error) {
			signerCalls++
			return append([]byte("DKIM-Signature: unexpected\r\n"), data...), nil
		},
		Logger: slog.New(slog.NewTextHandler(&relayLogs, nil)),
	}
	message := []byte("Message-ID: <relay-test@example.test>\r\nSubject: relay test\r\n\r\nbody\r\n")
	if err := server.Relay(context.Background(), "sender@example.test", "recipient@remote.test", message); err != nil {
		t.Fatalf("Relay() error = %v", err)
	}
	if err := <-relayErrors; err != nil {
		t.Fatal(err)
	}
	if signerCalls != 0 {
		t.Fatalf("DKIM signer called %d times by Relay(), want 0", signerCalls)
	}
	got := <-relayedData
	if strings.Contains(got, "DKIM-Signature:") {
		t.Fatalf("relayed message was DKIM-signed: %q", got)
	}
	if !strings.Contains(got, "Subject: relay test") {
		t.Fatalf("relayed message missing original content: %q", got)
	}
	if got := relayLogs.String(); !strings.Contains(got, "message_id=<relay-test@example.test>") || !strings.Contains(got, `response="250 2.6.0 <queue-id@example.test> Queued mail for delivery"`) {
		t.Fatalf("relay logs missing message ID or final MX response: %s", got)
	}
}

func TestForwardingSenderDomainWarning(t *testing.T) {
	tests := []struct {
		name                 string
		sender               string
		message              string
		recipient            string
		additionalRecipients []string
		wantWarning          bool
		wantHeader           string
		wantDomain           string
	}{
		{name: "local envelope and header", sender: "sender@example.test", message: "From: sender@example.test\r\n\r\nbody", wantWarning: false},
		{name: "foreign envelope", sender: "sender@comcast.net", message: "From: sender@example.test\r\n\r\nbody", wantWarning: true, wantHeader: "sender@example.test", wantDomain: "comcast.net"},
		{name: "foreign header", sender: "sender@example.test", message: "From: sender@comcast.net\r\n\r\nbody", wantWarning: true, wantHeader: "sender@comcast.net", wantDomain: "comcast.net"},
		{name: "invalid header falls back to envelope", sender: "sender@comcast.net", message: "From: not-an-address\r\n\r\nbody", wantWarning: true, wantDomain: "comcast.net"},
		{name: "inbound split delivery to local mailbox", sender: "Pratt-Ken@n-ask.com", message: "From: Pratt-Ken@n-ask.com\r\n\r\nbody", recipient: "ken@example.test", wantWarning: false},
		{name: "mixed local and external recipients", sender: "Pratt-Ken@n-ask.com", message: "From: Pratt-Ken@n-ask.com\r\n\r\nbody", recipient: "ken@example.test", additionalRecipients: []string{"recipient@remote.test"}, wantWarning: true, wantHeader: "Pratt-Ken@n-ask.com", wantDomain: "n-ask.com"},
		{name: "null sender", sender: "", message: "From: sender@comcast.net\r\n\r\nbody", wantWarning: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			server := &Server{
				LocalDomain: func(domain string) bool { return domain == "example.test" },
				SplitForward: func(context.Context, string, string, []byte, func(context.Context, string, string, []byte) error) error {
					return nil
				},
				Logger: slog.New(slog.NewTextHandler(&logs, nil)),
			}
			recipients := []string{tt.recipient}
			if tt.recipient == "" {
				recipients[0] = "recipient@remote.test"
			}
			recipients = append(recipients, tt.additionalRecipients...)
			_, err := server.deliverProcessed(context.Background(), transaction{
				from:    tt.sender,
				forward: recipients,
			}, nil, []byte(tt.message))
			if err != nil {
				t.Fatalf("deliverProcessed() error = %v", err)
			}
			got := logs.String()
			warning := strings.Contains(got, "SMTP forwarding sender domain is not local")
			if warning != tt.wantWarning {
				t.Fatalf("warning logged = %t, want %t; logs: %s", warning, tt.wantWarning, got)
			}
			if tt.wantWarning {
				if !strings.Contains(got, "domain="+tt.wantDomain) {
					t.Errorf("warning missing domain %q: %s", tt.wantDomain, got)
				}
				if tt.wantHeader != "" && !strings.Contains(got, "header_from="+tt.wantHeader) {
					t.Errorf("warning missing header From %q: %s", tt.wantHeader, got)
				}
			}
		})
	}
}

func TestSMTPStoresLocalMailboxWhenSplitForwardConfigured(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	splitCalls := 0
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(address string) (string, bool) {
			return "alice", strings.EqualFold(address, "alice@example.test")
		},
		SplitForward: func(context.Context, string, string, []byte, func(context.Context, string, string, []byte) error) error {
			splitCalls++
			return nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	if err := clientConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go server.handle(context.Background(), serverConn)
	reader := bufio.NewReader(clientConn)
	readLine := func() string {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimRight(line, "\r\n")
	}
	readReply := func() string {
		line := readLine()
		for len(line) > 3 && line[3] == '-' {
			line = readLine()
		}
		return line
	}
	write := func(command string) {
		t.Helper()
		if _, err := io.WriteString(clientConn, command+"\r\n"); err != nil {
			t.Fatal(err)
		}
	}
	if got := readReply(); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("greeting = %q", got)
	}
	write("EHLO localhost")
	if got := readReply(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("EHLO response = %q", got)
	}
	write("MAIL FROM:<sender@example.test>")
	if got := readReply(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	write("RCPT TO:<alice@example.test>")
	if got := readReply(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RCPT response = %q", got)
	}
	write("DATA")
	if got := readReply(); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("DATA response = %q", got)
	}
	if _, err := io.WriteString(clientConn, "From: sender@example.test\r\nTo: alice@example.test\r\nSubject: split local\r\n\r\nbody\r\n.\r\n"); err != nil {
		t.Fatal(err)
	}
	if got := readReply(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("delivery response = %q", got)
	}
	write("QUIT")
	if got := readReply(); !strings.HasPrefix(got, "221 ") {
		t.Fatalf("QUIT response = %q", got)
	}
	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("stored messages = %d, want 1", len(messages))
	}
	if splitCalls != 0 {
		t.Fatalf("SplitForward called %d times for local SMTP delivery, want 0", splitCalls)
	}
}

func (p *countingProcessor) Name() string { return "counting" }

func (p *countingProcessor) Initialize(context.Context, *slog.Logger, map[string]any) error {
	return nil
}

func (p *countingProcessor) Process(context.Context, *plugins.Message) (plugins.Result, error) {
	p.calls++
	return plugins.Result{Decision: plugins.Accept}, nil
}

func (p *mailboxProcessor) Name() string { return "mailbox" }

func (p *mailboxProcessor) Initialize(context.Context, *slog.Logger, map[string]any) error {
	return nil
}

func (p *mailboxProcessor) Process(_ context.Context, message *plugins.Message) (plugins.Result, error) {
	p.mailboxes = append(p.mailboxes, message.Mailbox)
	p.recipients = append(p.recipients, message.Recipient)
	message.Data = []byte("X-Mailbox: " + message.Mailbox + "\r\n\r\nbody")
	return plugins.Result{Decision: plugins.Accept}, nil
}

func (p *failingProcessor) Name() string { return "broken" }

func (p *failingProcessor) Initialize(context.Context, *slog.Logger, map[string]any) error {
	return nil
}

func (p *failingProcessor) Process(_ context.Context, message *plugins.Message) (plugins.Result, error) {
	message.Data = []byte("plugin replacement")
	message.Folder = "Broken"
	return plugins.Result{}, p.err
}

func TestPluginMessageIncludesAbsoluteUserMaildir(t *testing.T) {
	root := t.TempDir()
	store, err := maildir.New(root)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	message := server.pluginMessage(transaction{mailboxes: []string{"alice"}}, []byte("message"), "192.0.2.1:25")
	want := filepath.Join(root, "alice", "Maildir")
	if message.Maildir != want {
		t.Fatalf("plugin Maildir = %q, want %q", message.Maildir, want)
	}
	if message.Mailbox != "alice" {
		t.Fatalf("plugin Mailbox = %q, want alice", message.Mailbox)
	}
	if !filepath.IsAbs(message.Maildir) {
		t.Fatalf("plugin Maildir = %q, want absolute path", message.Maildir)
	}
}

func TestSMTPProcessesEachLocalMailboxSeparately(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	processors := plugins.New(slog.Default())
	processor := &mailboxProcessor{}
	if err := processor.Initialize(context.Background(), nil, nil); err != nil {
		t.Fatal(err)
	}

	processors.Add(processor, nil)

	server := &Server{Store: store, Processors: processors}
	tx := transaction{
		from:            "sender@example.test",
		recipients:      []string{"alice@example.test", "bob@example.test"},
		mailboxes:       []string{"alice", "bob"},
		localRecipients: []string{"alice@example.test", "bob@example.test"},
	}
	data := []byte("Subject: original\r\n\r\nbody")
	deliveries, result := server.processLocalRecipients(context.Background(), tx, data, "192.0.2.1:25")
	if result.Decision != plugins.Accept {
		t.Fatalf("processing result = %#v, want accept", result)
	}
	if got, want := strings.Join(processor.mailboxes, ","), "alice,bob"; got != want {
		t.Fatalf("processed mailboxes = %q, want %q", got, want)
	}
	if got, want := strings.Join(processor.recipients, ","), "alice@example.test,bob@example.test"; got != want {
		t.Fatalf("processed recipients = %q, want %q", got, want)
	}
	if len(deliveries) != 2 {
		t.Fatalf("deliveries = %d, want 2", len(deliveries))
	}
	if got, want := string(data), "Subject: original\r\n\r\nbody"; got != want {
		t.Fatalf("original data = %q, want %q", got, want)
	}
	if _, err := server.deliverProcessed(context.Background(), tx, deliveries, data); err != nil {
		t.Fatal(err)
	}
	for _, mailbox := range []string{"alice", "bob"} {
		messages, listErr := store.List(mailbox)
		if listErr != nil {
			t.Fatal(listErr)
		}
		if len(messages) != 1 {
			t.Fatalf("%s messages = %d, want 1", mailbox, len(messages))
		}
		got, readErr := store.Read(messages[0])
		if readErr != nil {
			t.Fatal(readErr)
		}
		want := []byte("Return-Path: <sender@example.test>\r\nX-Mailbox: " + mailbox + "\r\n\r\nbody")
		if !bytes.Equal(got, want) {
			t.Fatalf("%s message = %q, want %q", mailbox, got, want)
		}
	}
}

func TestSMTPPluginWhitelistUsesEachLocalEnvelopeRecipient(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	processors := plugins.New(slog.Default())
	processor := &mailboxProcessor{}
	if err = processor.Initialize(context.Background(), slog.Default(), nil); err != nil {
		t.Fatal(err)
	}
	processors.Add(processor, map[string]struct{}{"alice@example.test": struct{}{}})
	server := &Server{Store: store, Processors: processors}
	tx := transaction{
		from:            "sender@example.test",
		recipients:      []string{"alice@example.test", "bob@example.test"},
		mailboxes:       []string{"alice", "bob"},
		localRecipients: []string{"alice@example.test", "bob@example.test"},
	}
	deliveries, result := server.processLocalRecipients(context.Background(), tx, []byte("Subject: original\r\n\r\nbody"), "192.0.2.1:25")
	if result.Decision != plugins.Accept || len(deliveries) != 2 {
		t.Fatalf("processing result = %#v, deliveries = %d; want accept and both deliveries", result, len(deliveries))
	}
	if got := strings.Join(processor.mailboxes, ","); got != "alice" {
		t.Fatalf("whitelisted plugin ran for mailboxes %q, want alice only", got)
	}
	if got := strings.Join(processor.recipients, ","); got != "alice@example.test" {
		t.Fatalf("whitelisted plugin saw recipients %q, want alice@example.test", got)
	}
	if !bytes.Equal(deliveries[1].message.Data, []byte("Subject: original\r\n\r\nbody")) {
		t.Fatal("non-whitelisted mailbox message was unexpectedly processed")
	}
}

func (p *folderProcessor) Name() string { return "folder" }

func (p *folderProcessor) Initialize(context.Context, *slog.Logger, map[string]any) error {
	return nil
}

func (p *folderProcessor) Process(context.Context, *plugins.Message) (plugins.Result, error) {
	return plugins.Result{Decision: plugins.Accept, Folder: p.folder}, nil
}

func TestParseSMTPPathAcceptsESMTPParameters(t *testing.T) {
	testSender := os.Getenv("MYMAIL_TEST_SENDER")
	if testSender == "" {
		t.Fatal("MYMAIL_TEST_SENDER must be set before running tests")
	}
	address, params, ok := parseSMTPPath("FROM:<"+testSender+"> BODY=8BITMIME", "FROM:")
	if !ok || address != testSender || params["BODY"] != "8BITMIME" {
		t.Fatalf("parseSMTPPath() = %q, %#v, %t; want %s, BODY=8BITMIME, true", address, params, ok, testSender)
	}
}

func TestSMTPAuthenticationResponseDelayIsBounded(t *testing.T) {
	limiter := auth.NewLimiter(auth.Config{
		MaxAttemptsPerConnection: 5,
		MaxFailuresPerIP:         10,
		MaxFailuresPerAccount:    10,
		BackoffBase:              100 * time.Millisecond,
		BackoffMax:               time.Second,
		ResponseDelayMax:         10 * time.Millisecond,
		FailureWindow:            time.Minute,
	})
	server := &Server{
		Authenticate: func(string, string) bool { return false },
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00alice@example.test\x00wrong"))
	var response string
	start := time.Now()
	err := server.authenticate(
		context.Background(),
		"PLAIN "+credentials,
		bufio.NewReader(strings.NewReader("")),
		func(format string, args ...any) error {
			response = fmt.Sprintf(format, args...)
			return nil
		},
		new(bool),
		new(string),
		"192.0.2.40:2525",
		limiter.NewConnection("smtp", "192.0.2.40:2525"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 5*time.Millisecond || elapsed >= 80*time.Millisecond {
		t.Fatalf("authentication response delay = %v, want at least 5ms and below 80ms", elapsed)
	}
	if response != "535 5.7.8 authentication credentials invalid" {
		t.Fatalf("authentication response = %q", response)
	}
}

func TestSMTPAuthenticateContextAllowsExternalRecipient(t *testing.T) {
	server := &Server{
		Hostname: "mail.example.test",
		AuthenticateContext: func(_ context.Context, username, password string) (bool, error) {
			return username == "alice@example.test" && password == "secret", nil
		},
		Resolve:     func(string) (string, bool) { return "", false },
		LocalDomain: func(string) bool { return false },
		SplitForward: func(context.Context, string, string, []byte, func(context.Context, string, string, []byte) error) error {
			return nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	if err := clientConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go server.handle(context.Background(), serverConn)

	reader := bufio.NewReader(clientConn)
	readLine := func() string {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimRight(line, "\r\n")
	}
	write := func(line string) {
		t.Helper()
		if _, err := io.WriteString(clientConn, line+"\r\n"); err != nil {
			t.Fatal(err)
		}
	}

	readLine() // greeting
	write("EHLO localhost")
	for {
		if strings.HasPrefix(readLine(), "250 ") {
			break
		}
	}
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00alice@example.test\x00secret"))
	write("AUTH PLAIN " + credentials)
	if got := readLine(); !strings.HasPrefix(got, "235 ") {
		t.Fatalf("AUTH response = %q, want 235", got)
	}
	write("MAIL FROM:<alice@example.test>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	write("RCPT TO:<bob@outside.test>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RCPT response = %q, want accepted external recipient", got)
	}
}

func TestSMTPAuthenticateContextErrorReturnsTemporaryFailure(t *testing.T) {
	server := &Server{
		AuthenticateContext: func(context.Context, string, string) (bool, error) {
			return false, errors.New("split link unavailable")
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00alice@example.test\x00secret"))
	var response string
	err := server.authenticate(
		context.Background(),
		"PLAIN "+credentials,
		bufio.NewReader(strings.NewReader("")),
		func(format string, args ...any) error {
			response = fmt.Sprintf(format, args...)
			return nil
		},
		new(bool),
		new(string),
		"192.0.2.40:2525",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if response != "454 4.7.0 authentication temporarily unavailable" {
		t.Fatalf("authentication response = %q, want temporary failure", response)
	}
}

func TestServerSubmitForwardsThroughDKIMSplitPath(t *testing.T) {
	message := []byte("Subject: split submit\r\n\r\nbody")
	var forwarded []byte
	var server *Server
	server = &Server{
		Resolve: func(string) (string, bool) { return "", false },
		DKIMSigner: func(data []byte) ([]byte, error) {
			return append([]byte("DKIM-Signature: signed\r\n"), data...), nil
		},
		SplitForward: func(_ context.Context, _, _ string, data []byte, _ func(context.Context, string, string, []byte) error) error {
			forwarded = data
			return nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := server.Submit(context.Background(), "alice@example.test", "bob@outside.test", message); err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	if !strings.HasPrefix(string(forwarded), "DKIM-Signature: signed\r\n") {
		t.Fatalf("forwarded message = %q, want DKIM signature", forwarded)
	}
	if !bytes.HasSuffix(forwarded, message) {
		t.Fatalf("forwarded message %q does not contain original message %q", forwarded, message)
	}
}

func TestSMTPDeliveryReachesResolvedInbox(t *testing.T) {
	testSender := os.Getenv("MYMAIL_TEST_SENDER")
	if testSender == "" {
		t.Fatal("MYMAIL_TEST_SENDER must be set before running tests")
	}
	testUsername := os.Getenv("MYMAIL_TEST_USERNAME")
	if testUsername == "" {
		t.Fatal("MYMAIL_TEST_USERNAME must be set before running tests")
	}
	testAddress := os.Getenv("MYMAIL_TEST_ADDRESS")
	if testAddress == "" {
		t.Fatal("MYMAIL_TEST_ADDRESS must be set before running tests")
	}
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	processors := plugins.New(slog.Default())
	processor := &countingProcessor{}
	if err = processor.Initialize(context.Background(), slog.Default(), nil); err != nil {
		t.Fatal(err)
	}
	processors.Add(processor, nil)
	server := &Server{
		Hostname:   "mail.example.test",
		Store:      store,
		Processors: processors,
		Resolve: func(address string) (string, bool) {
			return testUsername, strings.EqualFold(address, testAddress)
		},
		Authenticate: func(username, password string) bool {
			return username == testUsername && password == "changeit"
		},
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go server.handle(context.Background(), serverConn)

	reader := bufio.NewReader(clientConn)
	readLine := func() string {
		t.Helper()
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		return strings.TrimRight(line, "\r\n")
	}
	write := func(line string) {
		t.Helper()
		if _, writeErr := io.WriteString(clientConn, line+"\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	if got := readLine(); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("greeting = %q", got)
	}
	write("EHLO localhost")
	for {
		response := readLine()
		if strings.HasPrefix(response, "250 ") {
			break
		}
		if !strings.HasPrefix(response, "250-") {
			t.Fatalf("unexpected EHLO response = %q", response)
		}
	}
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00" + testUsername + "\x00changeit"))
	write("AUTH PLAIN " + credentials)
	if got := readLine(); !strings.HasPrefix(got, "235 ") {
		t.Fatalf("AUTH response = %q", got)
	}
	write("MAIL FROM:<" + testSender + "> BODY=8BITMIME")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	write("RCPT TO:<" + testAddress + ">")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RCPT response = %q", got)
	}
	write("DATA")
	if got := readLine(); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("DATA response = %q", got)
	}
	write("From: " + testSender + "\r\nTo: " + testAddress + "\r\nSubject: delivery test\r\n\r\nhello")
	write(".")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("delivery response = %q", got)
	}

	messages, err := store.List(testUsername)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("inbox messages = %d, want 1", len(messages))
	}
	if processor.calls != 1 {
		t.Fatalf("local message invoked %d processors, want 1", processor.calls)
	}
	output := logs.String()
	for _, expected := range []string{
		`msg="SMTP action"`,
		`command=AUTH`,
		`msg="SMTP authentication"`,
		`username=` + testUsername,
		`success=true`,
		`msg="SMTP message received"`,
		`from=` + testSender,
		`to=[` + testAddress + `]`,
		`subject="delivery test"`,
		`msg="SMTP message processed"`,
		`decision=Accept`,
		`msg="SMTP local delivery completed"`,
		`msg="SMTP delivery completed"`,
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("SMTP logs missing %q: %s", expected, output)
		}
	}
	if strings.Contains(output, "changeit") || strings.Contains(output, credentials) || strings.Contains(output, "hello") {
		t.Fatalf("SMTP logs exposed sensitive message data: %s", output)
	}
}

func TestPluginDeliveryCreatesMissingFolder(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	processors := plugins.New(slog.Default())
	processor := &folderProcessor{folder: "PluginArchive"}
	if err = processor.Initialize(context.Background(), slog.Default(), nil); err != nil {
		t.Fatal(err)
	}
	processors.Add(processor, nil)
	message := &plugins.Message{Data: []byte("Subject: plugin folder\r\n\r\nbody")}
	result := processors.Process(context.Background(), message)
	if result.Decision != plugins.Accept || message.Folder != "PluginArchive" {
		t.Fatalf("plugin result = %#v, message = %#v", result, message)
	}

	server := &Server{Store: store}
	if err := server.deliver(context.Background(), transaction{mailboxes: []string{"alice"}}, message); err != nil {
		t.Fatal(err)
	}
	folders, err := store.ListMailboxes("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(folders) != 1 || folders[0] != "PluginArchive" {
		t.Fatalf("folders = %#v, want [PluginArchive]", folders)
	}
	messages, err := store.List("alice/PluginArchive")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("plugin folder messages = %d, want 1", len(messages))
	}
}

func TestSMTPPluginErrorLogsAndDeliversOriginalMessage(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	processors := plugins.New(slog.Default())
	processor := &failingProcessor{err: fmt.Errorf("service unavailable")}
	if err = processor.Initialize(context.Background(), slog.Default(), nil); err != nil {
		t.Fatal(err)
	}
	processors.Add(processor, nil)
	server := &Server{
		Hostname:   "mail.example.test",
		Store:      store,
		Processors: processors,
		Resolve: func(address string) (string, bool) {
			return "alice", strings.EqualFold(address, "alice@mail.example.test")
		},
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go server.handle(context.Background(), serverConn)

	reader := bufio.NewReader(clientConn)
	readLine := func() string {
		t.Helper()
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		return strings.TrimRight(line, "\r\n")
	}
	write := func(line string) {
		t.Helper()
		if _, writeErr := io.WriteString(clientConn, line+"\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	if got := readLine(); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("greeting = %q", got)
	}
	write("EHLO localhost")
	for {
		response := readLine()
		if strings.HasPrefix(response, "250 ") {
			break
		}
		if !strings.HasPrefix(response, "250-") {
			t.Fatalf("unexpected EHLO response = %q", response)
		}
	}
	write("MAIL FROM:<sender@example.test>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	write("RCPT TO:<alice@mail.example.test>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RCPT response = %q", got)
	}
	write("DATA")
	if got := readLine(); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("DATA response = %q", got)
	}
	original := "From: sender@example.test\r\nTo: alice@mail.example.test\r\nSubject: unchanged\r\n\r\nbody\r\n"
	if _, err := io.WriteString(clientConn, original+".\r\n"); err != nil {
		t.Fatal(err)
	}
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("delivery response = %q", got)
	}

	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("inbox messages = %d, want 1", len(messages))
	}
	got, err := store.Read(messages[0])
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := []byte("Return-Path: <sender@example.test>\r\nReceived: from localhost (pipe) by mail.example.test with ESMTP; ")
	if !bytes.HasPrefix(got, wantPrefix) || !bytes.HasSuffix(got, []byte(original)) {
		t.Fatalf("stored message = %q, want trace headers followed by %q", got, original)
	}
	output := logs.String()
	for _, expected := range []string{`msg="SMTP plugin failed"`, `error="processor broken failed: service unavailable"`, `msg="SMTP delivery completed"`} {
		if !strings.Contains(output, expected) {
			t.Fatalf("SMTP logs missing %q: %s", expected, output)
		}
	}
}

func TestSMTPDeliveryForwardsUnknownDomainToMX(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	processors := plugins.New(slog.Default())
	processor := &countingProcessor{}
	if err := processor.Initialize(context.Background(), slog.Default(), nil); err != nil {
		t.Fatal(err)
	}
	processors.Add(processor, nil)
	server := &Server{
		Hostname:   "mail.local.test",
		Store:      store,
		Processors: processors,
		Resolve: func(address string) (string, bool) {
			return "alice", strings.EqualFold(address, "alice@local.test")
		},
		LocalDomain: func(domain string) bool { return strings.EqualFold(domain, "local.test") },
		Authenticate: func(username, password string) bool {
			return username == "relay" && password == "secret"
		},
		LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
			if domain != "remote.test" {
				t.Fatalf("MX lookup domain = %q", domain)
			}
			return []*net.MX{{Host: "mx.remote.test", Pref: 10}}, nil
		},
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}
	inboundServer, inboundClient := net.Pipe()
	defer inboundClient.Close()
	relayServer, relayClient := net.Pipe()
	defer relayServer.Close()
	server.DialSMTP = func(_ context.Context, address string) (net.Conn, error) {
		if address != "mx.remote.test:25" {
			t.Fatalf("MX dial address = %q", address)
		}
		return relayServer, nil
	}
	relayErrors := make(chan error, 1)
	var relayed bytes.Buffer
	go func() {
		reader := bufio.NewReader(relayClient)
		writer := bufio.NewWriter(relayClient)
		writeResponse := func(response string) error {
			if _, err := io.WriteString(writer, response+"\r\n"); err != nil {
				return err
			}
			return writer.Flush()
		}
		if err := writeResponse("220 mx.remote.test ESMTP"); err != nil {
			relayErrors <- err
			return
		}
		for _, response := range []string{"250 mx.remote.test", "250 sender ok", "250 recipient ok", "354 continue"} {
			if _, err := reader.ReadString('\n'); err != nil {
				relayErrors <- err
				return
			}
			if err := writeResponse(response); err != nil {
				relayErrors <- err
				return
			}
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				relayErrors <- err
				return
			}
			if line == ".\r\n" {
				break
			}
			relayed.WriteString(line)
		}
		if err := writeResponse("250 queued"); err != nil {
			relayErrors <- err
			return
		}
		if _, err := reader.ReadString('\n'); err != nil {
			relayErrors <- err
			return
		}
		relayErrors <- nil
	}()
	go server.handle(context.Background(), inboundServer)

	reader := bufio.NewReader(inboundClient)
	readLine := func() string {
		t.Helper()
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		return strings.TrimRight(line, "\r\n")
	}
	writeLine := func(line string) {
		t.Helper()
		if _, writeErr := io.WriteString(inboundClient, line+"\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if got := readLine(); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("greeting = %q", got)
	}
	writeLine("EHLO sender.test")
	for {
		response := readLine()
		if strings.HasPrefix(response, "250 ") {
			break
		}
		if !strings.HasPrefix(response, "250-") {
			t.Fatalf("unexpected EHLO response = %q", response)
		}
	}
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00relay\x00secret"))
	writeLine("AUTH PLAIN " + credentials)
	if got := readLine(); !strings.HasPrefix(got, "235 ") {
		t.Fatalf("AUTH response = %q", got)
	}
	writeLine("MAIL FROM:<sender@sender.test>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	writeLine("RCPT TO:<recipient@remote.test>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RCPT response = %q", got)
	}
	writeLine("DATA")
	if got := readLine(); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("DATA response = %q", got)
	}
	writeLine("From: sender@sender.test\r\nTo: recipient@remote.test\r\nSubject: relay test\r\n\r\n..dot-stuffed")
	writeLine(".")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("delivery response = %q", got)
	}
	if err := <-relayErrors; err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(relayed.String(), "Received: from sender.test (pipe) by mail.local.test with ESMTPA; ") || !strings.Contains(relayed.String(), "..dot-stuffed\r\n") || !strings.Contains(relayed.String(), "Subject: relay test") {
		t.Fatalf("relayed message = %q", relayed.String())
	}
	if processor.calls != 0 {
		t.Fatalf("forward-only message invoked %d processors, want 0", processor.calls)
	}
	output := logs.String()
	for _, expected := range []string{`route=forward`, `msg="SMTP forwarding attempt"`, `msg="SMTP forwarding completed"`} {
		if !strings.Contains(output, expected) {
			t.Fatalf("forwarding logs missing %q: %s", expected, output)
		}
	}
}

func TestSMTPForwardingWithDKIM(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privDER := x509.MarshalPKCS1PrivateKey(privKey)
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privDER,
	})
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	})

	signer, err := dkim.NewSigner("sender.test", "default", string(privPEM), string(pubPEM))
	if err != nil {
		t.Fatal(err)
	}

	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	relayServer, relayClient := net.Pipe()
	defer relayClient.Close()
	inboundServer, inboundClient := net.Pipe()
	defer inboundClient.Close()

	var logs bytes.Buffer
	server := &Server{
		Hostname: "mail.sender.test",
		Store:    store,
		Resolve:  func(string) (string, bool) { return "", false },
		LocalDomain: func(domain string) bool {
			return strings.EqualFold(domain, "sender.test")
		},
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mx.remote.test", Pref: 10}}, nil
		},
		DialSMTP: func(context.Context, string) (net.Conn, error) {
			return relayClient, nil
		},
		DKIMSigner: signer.Sign,
		Authenticate: func(username, password string) bool {
			return username == "relay" && password == "secret"
		},
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}

	var relayed bytes.Buffer
	relayErrors := make(chan error, 1)
	go func() {
		defer relayServer.Close()
		reader := bufio.NewReader(relayServer)
		writeResponse := func(line string) error {
			_, writeErr := io.WriteString(relayServer, line+"\r\n")
			return writeErr
		}
		if err := writeResponse("220 mx.remote.test ESMTP"); err != nil {
			relayErrors <- err
			return
		}
		for _, response := range []string{"250 mx.remote.test", "250 sender ok", "250 recipient ok", "354 continue"} {
			if _, err := reader.ReadString('\n'); err != nil {
				relayErrors <- err
				return
			}
			if err := writeResponse(response); err != nil {
				relayErrors <- err
				return
			}
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				relayErrors <- err
				return
			}
			if line == ".\r\n" {
				break
			}
			relayed.WriteString(line)
		}
		if err := writeResponse("250 queued"); err != nil {
			relayErrors <- err
			return
		}
		if _, err := reader.ReadString('\n'); err != nil {
			relayErrors <- err
			return
		}
		relayErrors <- nil
	}()
	go server.handle(context.Background(), inboundServer)

	reader := bufio.NewReader(inboundClient)
	readLine := func() string {
		t.Helper()
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		return strings.TrimRight(line, "\r\n")
	}
	writeLine := func(line string) {
		t.Helper()
		if _, writeErr := io.WriteString(inboundClient, line+"\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if got := readLine(); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("greeting = %q", got)
	}
	writeLine("EHLO sender.test")
	for {
		response := readLine()
		if strings.HasPrefix(response, "250 ") {
			break
		}
		if !strings.HasPrefix(response, "250-") {
			t.Fatalf("unexpected EHLO response = %q", response)
		}
	}
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00relay\x00secret"))
	writeLine("AUTH PLAIN " + credentials)
	if got := readLine(); !strings.HasPrefix(got, "235 ") {
		t.Fatalf("AUTH response = %q", got)
	}
	writeLine("MAIL FROM:<sender@sender.test>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	writeLine("RCPT TO:<recipient@remote.test>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RCPT response = %q", got)
	}
	writeLine("DATA")
	if got := readLine(); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("DATA response = %q", got)
	}
	writeLine("From: sender@sender.test\r\nTo: recipient@remote.test\r\nSubject: relay with dkim\r\n\r\nHello remote recipient")
	writeLine(".")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("delivery response = %q", got)
	}
	if err := <-relayErrors; err != nil {
		t.Fatal(err)
	}

	relayedData := relayed.Bytes()
	if !bytes.Contains(relayedData, []byte("DKIM-Signature:")) {
		t.Fatalf("relayed message missing DKIM-Signature header: %s", string(relayedData))
	}
	if !bytes.Contains(relayedData, []byte("d=sender.test")) {
		t.Fatalf("relayed message missing domain tag in DKIM-Signature: %s", string(relayedData))
	}

	if err := dkim.Verify(relayedData, signer.PublicKey()); err != nil {
		t.Fatalf("relayed message failed DKIM verification: %v", err)
	}

	if !strings.Contains(logs.String(), `msg="SMTP DKIM signature added"`) {
		t.Fatalf("logs missing DKIM signature log: %s", logs.String())
	}
}

func TestSMTPRejectsUnauthenticatedExternalRecipient(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lookupCalled := false
	server := &Server{
		Hostname: "mail.local.test",
		Store:    store,
		Resolve:  func(string) (string, bool) { return "", false },
		LocalDomain: func(domain string) bool {
			return strings.EqualFold(domain, "local.test")
		},
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			lookupCalled = true
			return nil, nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go server.handle(context.Background(), serverConn)

	reader := bufio.NewReader(clientConn)
	readLine := func() string {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimRight(line, "\r\n")
	}
	writeLine := func(line string) {
		t.Helper()
		if _, err := io.WriteString(clientConn, line+"\r\n"); err != nil {
			t.Fatal(err)
		}
	}

	if got := readLine(); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("greeting = %q", got)
	}
	writeLine("MAIL FROM:<sender@sender.test>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	writeLine("RCPT TO:<recipient@remote.test>")
	if got := readLine(); !strings.HasPrefix(got, "530 ") {
		t.Fatalf("unauthenticated external recipient response = %q", got)
	}
	if lookupCalled {
		t.Fatal("MX lookup performed for unauthenticated external recipient")
	}
}

func TestSMTPRejectsUnknownUserOnLocalDomain(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname:    "mail.local.test",
		Store:       store,
		Resolve:     func(string) (string, bool) { return "", false },
		LocalDomain: func(domain string) bool { return domain == "local.test" },
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go server.handle(context.Background(), serverConn)
	reader := bufio.NewReader(clientConn)
	readLine := func() string {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimRight(line, "\r\n")
	}
	writeLine := func(line string) { _, _ = io.WriteString(clientConn, line+"\r\n") }
	readLine()
	writeLine("MAIL FROM:<sender@remote.test>")
	readLine()
	writeLine("RCPT TO:<missing@local.test>")
	if got := readLine(); !strings.HasPrefix(got, "550 ") {
		t.Fatalf("unknown local recipient response = %q", got)
	}
}

func TestSMTPStartTLS(t *testing.T) {
	runSMTPStartTLSTest(t, true, false, "530 ")
}

func TestSMTPAuthRequiresTLSAndAllowsInboundMail(t *testing.T) {
	runSMTPStartTLSTest(t, false, true, "250 ")
}

func TestSMTPStartTLSHiddenUntilCertificateAvailable(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var available atomic.Bool
	server := &Server{
		Hostname:          "mail.example.test",
		StartTLSConfig:    testTLSConfig(t),
		TLSAvailable:      available.Load,
		RequireTLSForAuth: true,
		Store:             store,
		Resolve:           func(string) (string, bool) { return "", false },
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go server.handle(context.Background(), serverConn)

	reader := bufio.NewReader(clientConn)
	readLine := func() string {
		t.Helper()
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		return strings.TrimRight(line, "\r\n")
	}
	writeLine := func(line string) {
		t.Helper()
		if _, writeErr := io.WriteString(clientConn, line+"\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	ehlo := func() []string {
		t.Helper()
		writeLine("EHLO localhost")
		capabilities := make([]string, 0, 6)
		for len(capabilities) == 0 || strings.HasPrefix(capabilities[len(capabilities)-1], "250-") {
			capabilities = append(capabilities, readLine())
		}
		return capabilities
	}

	if greeting := readLine(); !strings.HasPrefix(greeting, "220 ") {
		t.Fatalf("greeting = %q", greeting)
	}
	if capabilities := ehlo(); containsLine(capabilities, "250-STARTTLS") {
		t.Fatalf("STARTTLS advertised without a certificate: %#v", capabilities)
	}
	writeLine("STARTTLS")
	if response := readLine(); !strings.HasPrefix(response, "454 ") {
		t.Fatalf("STARTTLS without a certificate response = %q, want 454", response)
	}

	available.Store(true)
	if capabilities := ehlo(); !containsLine(capabilities, "250-STARTTLS") {
		t.Fatalf("STARTTLS not advertised after a certificate became available: %#v", capabilities)
	}
}

func runSMTPStartTLSTest(t *testing.T, requireSTARTTLS, requireTLSForAuth bool, plaintextMailPrefix string) {
	t.Helper()
	testUsername := os.Getenv("MYMAIL_TEST_USERNAME")
	if testUsername == "" {
		t.Fatal("MYMAIL_TEST_USERNAME must be set before running tests")
	}
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname:          "mail.example.test",
		StartTLSConfig:    testTLSConfig(t),
		RequireSTARTTLS:   requireSTARTTLS,
		RequireTLSForAuth: requireTLSForAuth,
		Store:             store,
		Resolve:           func(string) (string, bool) { return "", false },
		Authenticate: func(username, password string) bool {
			return username == testUsername && password == "changeit"
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go server.handle(context.Background(), serverConn)

	reader := bufio.NewReader(clientConn)
	readLine := func() string {
		t.Helper()
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		return strings.TrimRight(line, "\r\n")
	}
	writeLine := func(line string) {
		t.Helper()
		if _, writeErr := io.WriteString(clientConn, line+"\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	if greeting := readLine(); !strings.HasPrefix(greeting, "220 ") {
		t.Fatalf("greeting = %q", greeting)
	}
	writeLine("EHLO localhost")
	capabilities := make([]string, 0, 6)
	for len(capabilities) == 0 || strings.HasPrefix(capabilities[len(capabilities)-1], "250-") {
		capabilities = append(capabilities, readLine())
	}
	if !containsLine(capabilities, "250-STARTTLS") {
		t.Fatalf("plaintext capabilities = %#v", capabilities)
	}
	if containsLine(capabilities, "250-AUTH PLAIN LOGIN") {
		t.Fatalf("plaintext capabilities advertise AUTH: %#v", capabilities)
	}
	writeLine("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+testUsername+"\x00changeit")))
	if response := readLine(); !strings.HasPrefix(response, "530 ") {
		t.Fatalf("plaintext AUTH response = %q", response)
	}
	writeLine("MAIL FROM:<sender@example.test>")
	if response := readLine(); !strings.HasPrefix(response, plaintextMailPrefix) {
		t.Fatalf("plaintext MAIL response = %q, want prefix %q", response, plaintextMailPrefix)
	}
	writeLine("STARTTLS")
	if response := readLine(); !strings.HasPrefix(response, "220 ") {
		t.Fatalf("STARTTLS response = %q", response)
	}

	tlsClient := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true, ServerName: "mail.example.test"}) // Test certificate is intentionally self-signed.
	if err := tlsClient.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tlsClient.Close()
	reader = bufio.NewReader(tlsClient)
	writeTLSLine := func(line string) {
		t.Helper()
		if _, writeErr := io.WriteString(tlsClient, line+"\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	writeTLSLine("EHLO localhost")
	secureCapabilities := make([]string, 0, 5)
	for len(secureCapabilities) == 0 || strings.HasPrefix(secureCapabilities[len(secureCapabilities)-1], "250-") {
		secureCapabilities = append(secureCapabilities, readLine())
	}
	if containsLine(secureCapabilities, "250-STARTTLS") {
		t.Fatalf("TLS capabilities still advertise STARTTLS: %#v", secureCapabilities)
	}
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00" + testUsername + "\x00changeit"))
	writeTLSLine("AUTH PLAIN " + credentials)
	if response := readLine(); !strings.HasPrefix(response, "235 ") {
		t.Fatalf("TLS AUTH response = %q", response)
	}
}

func TestSMTPImplicitTLSWithSplitForward(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	type forwardedMessage struct {
		from      string
		recipient string
		data      []byte
	}
	forwarded := make(chan forwardedMessage, 1)
	ready := make(chan struct{}, 1)
	server := &Server{
		Addr:      addr,
		TLSConfig: testTLSConfig(t),
		Hostname:  "mail.example.test",
		Resolve:   func(string) (string, bool) { return "", false },
		LocalDomain: func(string) bool {
			return false
		},
		AuthenticateContext: func(_ context.Context, username, password string) (bool, error) {
			return username == "alice@example.test" && password == "secret", nil
		},
		SplitForward: func(_ context.Context, from, recipient string, data []byte, _ func(context.Context, string, string, []byte) error) error {
			forwarded <- forwardedMessage{from: from, recipient: recipient, data: append([]byte(nil), data...)}
			return nil
		},
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnReady: func() { ready <- struct{}{} },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe(ctx) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for implicit-TLS SMTP listener")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("ListenAndServe() = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("timed out waiting for implicit-TLS SMTP listener shutdown")
		}
	})

	client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // The test listener uses a self-signed certificate.
		ServerName:         "mail.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	readLine := func() string {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimRight(line, "\r\n")
	}
	write := func(line string) {
		t.Helper()
		if _, err := io.WriteString(client, line+"\r\n"); err != nil {
			t.Fatal(err)
		}
	}
	if greeting := readLine(); !strings.HasPrefix(greeting, "220 ") {
		t.Fatalf("greeting = %q", greeting)
	}
	write("EHLO localhost")
	capabilities := make([]string, 0, 6)
	for {
		line := readLine()
		capabilities = append(capabilities, line)
		if strings.HasPrefix(line, "250 ") {
			break
		}
	}
	if !containsLine(capabilities, "250-AUTH PLAIN LOGIN") {
		t.Fatalf("implicit-TLS capabilities do not advertise AUTH: %#v", capabilities)
	}
	if containsLine(capabilities, "250-STARTTLS") {
		t.Fatalf("implicit-TLS capabilities advertise STARTTLS: %#v", capabilities)
	}
	write("STARTTLS")
	if response := readLine(); !strings.HasPrefix(response, "503 ") {
		t.Fatalf("STARTTLS response on implicit-TLS connection = %q, want 503", response)
	}
	credentials := base64.StdEncoding.EncodeToString([]byte("\x00alice@example.test\x00secret"))
	write("AUTH PLAIN " + credentials)
	if response := readLine(); !strings.HasPrefix(response, "235 ") {
		t.Fatalf("AUTH response = %q, want 235", response)
	}
	write("MAIL FROM:<alice@example.test>")
	if response := readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("MAIL response = %q, want 250", response)
	}
	write("RCPT TO:<recipient@external.test>")
	if response := readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("external RCPT response = %q, want 250", response)
	}
	write("DATA")
	if response := readLine(); !strings.HasPrefix(response, "354 ") {
		t.Fatalf("DATA response = %q, want 354", response)
	}
	if _, err := io.WriteString(client, "From: alice@example.test\r\nSubject: implicit TLS split submission\r\n\r\nbody\r\n.\r\n"); err != nil {
		t.Fatal(err)
	}
	if response := readLine(); !strings.HasPrefix(response, "250 ") {
		t.Fatalf("message response = %q, want 250", response)
	}
	select {
	case got := <-forwarded:
		if got.from != "alice@example.test" || got.recipient != "recipient@external.test" {
			t.Fatalf("SplitForward request = from %q recipient %q", got.from, got.recipient)
		}
		if !bytes.Contains(got.data, []byte("Subject: implicit TLS split submission")) {
			t.Fatalf("SplitForward data = %q, want submitted message", got.data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for split forwarding")
	}
}

func TestSMTPSpamdTrainingDelivery(t *testing.T) {
	spamdListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer spamdListener.Close()

	spamdErrors := make(chan error, 1)
	go func() {
		conn, acceptErr := spamdListener.Accept()
		if acceptErr != nil {
			spamdErrors <- acceptErr
			return
		}
		defer conn.Close()

		reader := bufio.NewReader(conn)
		reqLine, _ := reader.ReadString('\n')
		if got, want := strings.TrimSpace(reqLine), "TELL SPAMC/1.5"; got != want {
			spamdErrors <- fmt.Errorf("request line = %q, want %q", got, want)
			return
		}
		headers := make(map[string]string)
		for {
			line, _ := reader.ReadString('\n')
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			name, val, ok := strings.Cut(line, ":")
			if ok {
				headers[strings.ToLower(name)] = strings.TrimSpace(val)
			}
		}
		if got, want := headers["message-class"], "spam"; got != want {
			spamdErrors <- fmt.Errorf("Message-class = %q, want %q", got, want)
			return
		}
		if got, want := headers["user"], "kpratt"; got != want {
			spamdErrors <- fmt.Errorf("User = %q, want %q", got, want)
			return
		}
		length, _ := strconv.Atoi(headers["content-length"])
		body := make([]byte, length)
		_, _ = io.ReadFull(reader, body)
		if !strings.Contains(string(body), "Subject: Casino") {
			spamdErrors <- fmt.Errorf("trained body missing casino subject: %s", string(body))
			return
		}
		_, writeErr := fmt.Fprintf(conn, "SPAMD/1.1 0 EX_OK\r\nDidSet: local\r\n\r\n")
		spamdErrors <- writeErr
	}()

	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Ensure("kpratt"); err != nil {
		t.Fatal(err)
	}

	processors := plugins.New(slog.Default())
	spamdPlugin := plugins.NewSpamdClient()
	if err = spamdPlugin.Initialize(context.Background(), slog.Default(), map[string]any{"address": spamdListener.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	processors.Add(spamdPlugin, nil)

	server := &Server{
		Hostname:   "thepratts.info",
		Store:      store,
		Processors: processors,
		Resolve: func(address string) (string, bool) {
			if strings.EqualFold(address, "spam-kpratt@thepratts.info") {
				return "kpratt", true
			}
			return "", false
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go server.handle(context.Background(), serverConn)

	reader := bufio.NewReader(clientConn)
	readLine := func() string {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		return strings.TrimRight(line, "\r\n")
	}
	write := func(line string) {
		if _, writeErr := io.WriteString(clientConn, line+"\r\n"); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	readLine() // greeting
	write("EHLO localhost")
	for {
		line := readLine()
		if strings.HasPrefix(line, "250 ") {
			break
		}
	}
	write("MAIL FROM:<kenpratt@comcast.net>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL response = %q", got)
	}
	write("RCPT TO:<spam-kpratt@thepratts.info>")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("RCPT response = %q", got)
	}
	write("DATA")
	if got := readLine(); !strings.HasPrefix(got, "354 ") {
		t.Fatalf("DATA response = %q", got)
	}
	forwardedEmail := "From: spammer@example.com\r\nSubject: Casino\r\n\r\nwin cash"
	outer := fmt.Sprintf("From: kenpratt@comcast.net\r\nTo: spam-kpratt@thepratts.info\r\nSubject: Fwd: Casino\r\nContent-Type: multipart/mixed; boundary=XYZ\r\n\r\n--XYZ\r\nContent-Type: message/rfc822\r\n\r\n%s\r\n--XYZ--", forwardedEmail)
	write(outer)
	write(".")
	if got := readLine(); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("delivery response = %q", got)
	}

	if err := <-spamdErrors; err != nil {
		t.Fatal(err)
	}

	messages, err := store.List("kpratt")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("inbox messages = %d, want 1", len(messages))
	}
	deliveredData, err := os.ReadFile(messages[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	deliveredText := string(deliveredData)
	if !strings.Contains(deliveredText, "SpamAssassin training output: SPAM") {
		t.Fatalf("delivered message missing training output subject: %s", deliveredText)
	}
	if !strings.Contains(deliveredText, "DidSet: local") {
		t.Fatalf("delivered message missing DidSet header info: %s", deliveredText)
	}
}

func TestRelayMXUsesSTARTTLSWhenAdvertised(t *testing.T) {
	serverConfig := testTLSConfig(t)
	server := &Server{
		Hostname: "mail.example.test",
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mx.remote.test."}}, nil
		},
		DialSMTP: func(context.Context, string) (net.Conn, error) {
			client, peer := net.Pipe()
			go func() { _ = serveRelayTestPeer(peer, serverConfig, true, true, false) }()
			return client, nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := server.relayMX(context.Background(), "sender@example.test", "recipient@remote.test", []byte("Subject: test\r\n\r\nbody\r\n")); err != nil {
		t.Fatalf("relayMX() error = %v", err)
	}
}

func TestRelayMXRetriesPlaintextAfterSTARTTLSHandshakeFailure(t *testing.T) {
	var dialCount int
	peerErrors := make(chan error, 2)
	server := &Server{
		Hostname: "mail.example.test",
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mx.remote.test."}}, nil
		},
		DialSMTP: func(context.Context, string) (net.Conn, error) {
			dialCount++
			client, peer := net.Pipe()
			attempt := dialCount
			go func() {
				peerErrors <- serveRelayTestPeer(peer, nil, true, false, attempt == 1)
			}()
			return client, nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := server.relayMX(context.Background(), "sender@example.test", "recipient@remote.test", []byte("Subject: test\r\n\r\nbody\r\n")); err != nil {
		t.Fatalf("relayMX() error = %v", err)
	}
	if dialCount != 2 {
		t.Fatalf("SMTP dial count = %d, want initial connection plus one plaintext retry", dialCount)
	}
	for i := 0; i < 2; i++ {
		if err := <-peerErrors; err != nil {
			t.Errorf("mock MX attempt %d: %v", i+1, err)
		}
	}
}

func serveRelayTestPeer(connection net.Conn, serverConfig *tls.Config, advertiseSTARTTLS, acceptTLS, abortHandshake bool) error {
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	reader := bufio.NewReader(connection)
	write := func(line string) error {
		_, err := io.WriteString(connection, line+"\r\n")
		return err
	}
	read := func(want string) error {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if got := strings.TrimRight(line, "\r\n"); got != want {
			return fmt.Errorf("SMTP command = %q, want %q", got, want)
		}
		return nil
	}
	readMail := func() error {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		command := strings.TrimRight(line, "\r\n")
		prefix := "MAIL FROM:<sender@example.test>"
		if !strings.HasPrefix(command, prefix) {
			return fmt.Errorf("SMTP MAIL command = %q, want prefix %q", command, prefix)
		}
		parameters := strings.Fields(strings.TrimSpace(strings.TrimPrefix(command, prefix)))
		if len(parameters) != 1 || !strings.HasPrefix(parameters[0], "SIZE=") {
			return fmt.Errorf("SMTP MAIL parameters = %q, want SIZE", parameters)
		}
		size, err := strconv.ParseUint(strings.TrimPrefix(parameters[0], "SIZE="), 10, 64)
		if err != nil || size > 52428800 {
			return fmt.Errorf("SMTP SIZE parameter = %q, exceeds advertised peer limit", parameters[0])
		}
		return nil
	}
	if err := write("220 mx.remote.test ESMTP"); err != nil {
		return err
	}
	if err := read("EHLO mail.example.test"); err != nil {
		return err
	}
	if advertiseSTARTTLS {
		if err := write("250-mx.remote.test"); err != nil {
			return err
		}
		if err := write("250-STARTTLS"); err != nil {
			return err
		}
		if err := write("250 SIZE 52428800"); err != nil {
			return err
		}
	} else if err := write("250 mx.remote.test"); err != nil {
		return err
	}
	if acceptTLS || abortHandshake {
		if err := read("STARTTLS"); err != nil {
			return err
		}
		if err := write("220 Ready to start TLS"); err != nil {
			return err
		}
		if abortHandshake {
			return nil
		}
		tlsConnection := tls.Server(connection, serverConfig)
		if err := tlsConnection.Handshake(); err != nil {
			return err
		}
		connection = tlsConnection
		reader = bufio.NewReader(connection)
		write = func(line string) error {
			_, err := io.WriteString(connection, line+"\r\n")
			return err
		}
		if err := read("EHLO mail.example.test"); err != nil {
			return err
		}
		if err := write("250-mx.remote.test"); err != nil {
			return err
		}
		if err := write("250 SIZE 52428800"); err != nil {
			return err
		}
	}
	for _, exchange := range []struct{ command, response string }{
		{"MAIL FROM:<sender@example.test>", "250 sender ok"},
		{"RCPT TO:<recipient@remote.test>", "250 recipient ok"},
		{"DATA", "354 continue"},
	} {
		var err error
		if exchange.command == "MAIL FROM:<sender@example.test>" {
			err = readMail()
		} else {
			err = read(exchange.command)
		}
		if err != nil {
			return err
		}
		if err := write(exchange.response); err != nil {
			return err
		}
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if line == ".\r\n" {
			break
		}
	}
	return write("250 2.0.0 queued")
}

func containsLine(lines []string, want string) bool {
	for _, line := range lines {
		if line == want {
			return true
		}
	}
	return false
}

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	server := httptest.NewTLSServer(nil)
	config := server.TLS.Clone()
	server.Close()
	return config
}

func TestSMTPRecipientsUnavailableReturnsTemporaryFailure(t *testing.T) {
	for _, tt := range []struct {
		name                  string
		recipientsUnavailable bool
		wantResponse          string
	}{
		{name: "mailboxes unavailable", recipientsUnavailable: true, wantResponse: "451 4.3.0 local mailboxes temporarily unavailable"},
		{name: "mailboxes available", recipientsUnavailable: false, wantResponse: "530 5.7.0 authentication required for forwarding"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := &Server{
				Hostname: "mail.example.test",
				Resolve:  func(string) (string, bool) { return "", false },
				LocalDomain: func(string) bool {
					return false
				},
				SplitForward: func(context.Context, string, string, []byte, func(context.Context, string, string, []byte) error) error {
					return nil
				},
				RecipientsUnavailable: func() bool { return tt.recipientsUnavailable },
				Logger:                slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			serverConn, clientConn := net.Pipe()
			defer clientConn.Close()
			if err := clientConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				server.handle(context.Background(), serverConn)
				close(done)
			}()

			reader := bufio.NewReader(clientConn)
			readReply := func() string {
				t.Helper()
				line, err := reader.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				for len(line) > 3 && line[3] == '-' {
					line, err = reader.ReadString('\n')
					if err != nil {
						t.Fatal(err)
					}
				}
				return strings.TrimRight(line, "\r\n")
			}
			write := func(command string) {
				t.Helper()
				if _, err := io.WriteString(clientConn, command+"\r\n"); err != nil {
					t.Fatal(err)
				}
			}
			if got := readReply(); !strings.HasPrefix(got, "220 ") {
				t.Fatalf("greeting = %q", got)
			}
			write("EHLO localhost")
			if got := readReply(); !strings.HasPrefix(got, "250 ") {
				t.Fatalf("EHLO response = %q", got)
			}
			write("MAIL FROM:<sender@example.test>")
			if got := readReply(); !strings.HasPrefix(got, "250 ") {
				t.Fatalf("MAIL response = %q", got)
			}
			write("RCPT TO:<ken@thepratts.us>")
			if got := readReply(); got != tt.wantResponse {
				t.Fatalf("RCPT response = %q, want %q", got, tt.wantResponse)
			}

			_ = clientConn.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("SMTP handler did not stop")
			}
		})
	}
}
