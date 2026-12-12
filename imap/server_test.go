package imap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"mymail/auth"
	"mymail/maildir"
)

func testUsername(t *testing.T) string {
	t.Helper()
	username := os.Getenv("MYMAIL_TEST_USERNAME")
	if username == "" {
		t.Fatal("MYMAIL_TEST_USERNAME must be set before running tests")
	}
	return username
}

type imapTestSession struct {
	t        *testing.T
	conn     net.Conn
	reader   *bufio.Reader
	greeting string
}

func startIMAPTestSession(t *testing.T, server *Server) *imapTestSession {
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
	session := &imapTestSession{t: t, conn: clientConn, reader: bufio.NewReader(clientConn)}
	session.greeting = session.readLine()
	if !strings.HasPrefix(session.greeting, "* OK") {
		t.Fatalf("IMAP greeting = %q", session.greeting)
	}
	return session
}

func (s *imapTestSession) readLine() string {
	s.t.Helper()
	line, err := s.reader.ReadString('\n')
	if err != nil {
		s.t.Fatal(err)
	}
	return strings.TrimRight(line, "\r\n")
}

func (s *imapTestSession) writeLine(line string) {
	s.t.Helper()
	if _, err := io.WriteString(s.conn, line+"\r\n"); err != nil {
		s.t.Fatal(err)
	}
}

func readIMAPTaggedReply(session *imapTestSession, tag string) []string {
	session.t.Helper()
	var lines []string
	for {
		line := session.readLine()
		lines = append(lines, line)
		if strings.HasPrefix(line, tag+" ") {
			return lines
		}
	}
}

func (s *imapTestSession) login() {
	s.t.Helper()
	s.writeLine("a001 LOGIN alice@example.test secret")
	if response := s.readLine(); !strings.HasPrefix(response, "a001 OK") {
		s.t.Fatalf("LOGIN response = %q", response)
	}
}

func testIMAPSessionServer(t *testing.T) *Server {
	t.Helper()
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(username string) (string, bool) {
			return "alice", strings.EqualFold(username, "alice@example.test")
		},
		Authenticate: func(username, password string) bool {
			return username == "alice@example.test" && password == "secret"
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func TestIMAPRejectsSecondLoginAndAuthenticate(t *testing.T) {
	session := startIMAPTestSession(t, testIMAPSessionServer(t))
	session.login()
	session.writeLine("a002 LOGIN alice@example.test secret")
	if response := session.readLine(); !strings.HasPrefix(response, "a002 BAD ") {
		t.Fatalf("second LOGIN response = %q, want BAD", response)
	}
	session.writeLine("a003 AUTHENTICATE PLAIN")
	if response := session.readLine(); !strings.HasPrefix(response, "a003 BAD ") {
		t.Fatalf("second AUTHENTICATE response = %q, want BAD without a continuation", response)
	}
	session.writeLine("a004 NOOP")
	if response := session.readLine(); response != "a004 OK NOOP completed" {
		t.Fatalf("NOOP after rejected reauthentication = %q", response)
	}
}

func TestIMAPLoginWithQuotedEscapesAndLiteralPasswords(t *testing.T) {
	t.Run("quoted escapes", func(t *testing.T) {
		server := testIMAPSessionServer(t)
		server.Authenticate = func(username, password string) bool {
			return username == "alice@example.test" && password == `secret"quoted`
		}
		session := startIMAPTestSession(t, server)
		session.writeLine(`a001 LOGIN alice@example.test "secret\"quoted"`)
		if response := session.readLine(); !strings.HasPrefix(response, "a001 OK") {
			t.Fatalf("LOGIN with escaped quote response = %q", response)
		}
	})

	t.Run("synchronizing literal", func(t *testing.T) {
		session := startIMAPTestSession(t, testIMAPSessionServer(t))
		session.writeLine("a001 LOGIN alice@example.test {6}")
		if response := session.readLine(); response != "+ Ready for literal data" {
			t.Fatalf("LOGIN literal continuation = %q", response)
		}
		if _, err := io.WriteString(session.conn, "secret\r\n"); err != nil {
			t.Fatal(err)
		}
		if response := session.readLine(); !strings.HasPrefix(response, "a001 OK") {
			t.Fatalf("LOGIN with literal password response = %q", response)
		}
	})

	t.Run("non-synchronizing literal", func(t *testing.T) {
		session := startIMAPTestSession(t, testIMAPSessionServer(t))
		if _, err := io.WriteString(session.conn, "a001 LOGIN alice@example.test {6+}\r\nsecret\r\n"); err != nil {
			t.Fatal(err)
		}
		if response := session.readLine(); !strings.HasPrefix(response, "a001 OK") {
			t.Fatalf("LOGIN with non-synchronizing literal password response = %q", response)
		}
	})
}

func TestIMAPAppendLogsRedactLiteralBody(t *testing.T) {
	arguments := imapLogArguments("APPEND", []string{"INBOX", "private message body"})
	if strings.Contains(strings.Join(arguments, " "), "private message body") {
		t.Fatalf("APPEND log arguments expose literal body: %#v", arguments)
	}
	if arguments[len(arguments)-1] != "[LITERAL REDACTED]" {
		t.Fatalf("APPEND log arguments = %#v", arguments)
	}
}

func TestIMAPCapabilitiesAndGreetingAdvertiseImplementedExtensions(t *testing.T) {
	server := testIMAPSessionServer(t)
	server.RequireSTARTTLS = true
	server.StartTLSConfig = &tls.Config{}
	server.Version = "1.2.3"
	session := startIMAPTestSession(t, server)
	greeting := session.greeting
	if !strings.Contains(greeting, "[CAPABILITY ") || !strings.Contains(greeting, "LITERAL+") || !strings.Contains(greeting, "SASL-IR") {
		t.Fatalf("greeting capabilities = %q", greeting)
	}
	session.writeLine("a001 CAPABILITY")
	capabilityLine := session.readLine()
	if !strings.HasPrefix(capabilityLine, "* CAPABILITY ") {
		t.Fatalf("CAPABILITY response = %q", capabilityLine)
	}
	if response := session.readLine(); response != "a001 OK CAPABILITY completed" {
		t.Fatalf("CAPABILITY completion = %q", response)
	}
	for _, capability := range []string{"IMAP4rev1", "LITERAL+", "SASL-IR", "NAMESPACE", "ID", "IDLE", "UIDPLUS", "LOGINDISABLED", "STARTTLS"} {
		if !strings.Contains(capabilityLine, capability) {
			t.Errorf("CAPABILITY response %q missing %s", capabilityLine, capability)
		}
	}
	if strings.Contains(capabilityLine, " APPEND") || strings.Contains(capabilityLine, "AUTH=") {
		t.Fatalf("CAPABILITY response advertises unavailable capabilities: %q", capabilityLine)
	}
	secureCapabilities := server.capabilitiesForTLS(true)
	if !strings.Contains(secureCapabilities, "AUTH=PLAIN") || strings.Contains(secureCapabilities, "LOGINDISABLED") || strings.Contains(secureCapabilities, " APPEND") {
		t.Fatalf("TLS capabilities = %q", secureCapabilities)
	}
}

func TestIMAPAuthenticateCancellationBase64AndAuthzid(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		session := startIMAPTestSession(t, testIMAPSessionServer(t))
		session.writeLine("a001 AUTHENTICATE PLAIN")
		if response := session.readLine(); response != "+ " {
			t.Fatalf("AUTHENTICATE challenge = %q", response)
		}
		session.writeLine("*")
		if response := session.readLine(); !strings.HasPrefix(response, "a001 BAD ") {
			t.Fatalf("AUTHENTICATE cancel response = %q, want BAD", response)
		}
		session.writeLine("a002 NOOP")
		if response := session.readLine(); response != "a002 OK NOOP completed" {
			t.Fatalf("NOOP after AUTHENTICATE cancel = %q", response)
		}
	})

	t.Run("bad base64", func(t *testing.T) {
		session := startIMAPTestSession(t, testIMAPSessionServer(t))
		session.writeLine("a001 AUTHENTICATE PLAIN !")
		if response := session.readLine(); !strings.HasPrefix(response, "a001 BAD ") {
			t.Fatalf("AUTHENTICATE bad base64 response = %q, want BAD", response)
		}
	})

	t.Run("mismatched authzid", func(t *testing.T) {
		session := startIMAPTestSession(t, testIMAPSessionServer(t))
		credentials := base64.StdEncoding.EncodeToString([]byte("other\x00alice@example.test\x00secret"))
		session.writeLine("a001 AUTHENTICATE PLAIN " + credentials)
		if response := session.readLine(); !strings.HasPrefix(response, "a001 NO [AUTHENTICATIONFAILED]") {
			t.Fatalf("AUTHENTICATE mismatched authzid response = %q, want NO", response)
		}
	})
}

func TestIMAPAuthenticationLimitSendsUntaggedBYE(t *testing.T) {
	server := testIMAPSessionServer(t)
	server.Authenticate = func(string, string) bool { return false }
	server.AuthLimiter = auth.NewLimiter(auth.Config{
		MaxAttemptsPerConnection: 1,
		MaxFailuresPerIP:         10,
		MaxFailuresPerAccount:    10,
		BackoffBase:              time.Millisecond,
		BackoffMax:               time.Millisecond,
		ResponseDelayMax:         time.Millisecond,
		FailureWindow:            time.Minute,
	})
	session := startIMAPTestSession(t, server)
	session.writeLine("a001 LOGIN alice@example.test wrong")
	if response := session.readLine(); !strings.HasPrefix(response, "a001 NO ") {
		t.Fatalf("first LOGIN response = %q", response)
	}
	session.writeLine("a002 LOGIN alice@example.test wrong")
	if response := session.readLine(); !strings.HasPrefix(response, "* BYE ") {
		t.Fatalf("authentication limit response = %q, want untagged BYE", response)
	}
}

func TestIMAPIDIdleAndNamespaceSessionBehavior(t *testing.T) {
	session := startIMAPTestSession(t, testIMAPSessionServer(t))
	session.writeLine("a001 NAMESPACE")
	if response := session.readLine(); !strings.HasPrefix(response, "a001 NO ") {
		t.Fatalf("unauthenticated NAMESPACE response = %q, want NO", response)
	}
	session.writeLine("a002 LOGIN alice@example.test secret")
	if response := session.readLine(); !strings.HasPrefix(response, "a002 OK") {
		t.Fatalf("LOGIN response = %q", response)
	}
	session.writeLine("a003 NAMESPACE")
	if response := session.readLine(); response != `* NAMESPACE (("" ".")) NIL NIL` {
		t.Fatalf("NAMESPACE response = %q", response)
	}
	if response := session.readLine(); response != "a003 OK NAMESPACE completed" {
		t.Fatalf("NAMESPACE completion = %q", response)
	}
	session.writeLine("a004 ID NIL")
	if response := session.readLine(); response != `* ID ("name" "MyMail" "version" "devel")` {
		t.Fatalf("ID response = %q", response)
	}
	if response := session.readLine(); response != "a004 OK ID completed" {
		t.Fatalf("ID completion = %q", response)
	}
	session.writeLine("a005 IDLE")
	if response := session.readLine(); response != "+ idling" {
		t.Fatalf("IDLE without selected mailbox response = %q", response)
	}
	session.writeLine("DONE")
	if response := session.readLine(); response != "a005 OK IDLE terminated" {
		t.Fatalf("IDLE completion = %q", response)
	}
}

func TestIMAPStatusItemsAndStoreSyntax(t *testing.T) {
	server := testIMAPSessionServer(t)
	if _, err := server.Store.Deliver("alice", []byte("Subject: status\r\n\r\nmessage\r\n")); err != nil {
		t.Fatal(err)
	}
	session := startIMAPTestSession(t, server)
	session.login()
	session.writeLine("a002 STATUS INBOX (MESSAGES UIDNEXT)")
	if response := session.readLine(); response != `* STATUS "INBOX" (MESSAGES 1 UIDNEXT 2)` {
		t.Fatalf("STATUS response = %q, want only requested items", response)
	}
	if response := session.readLine(); response != "a002 OK STATUS completed" {
		t.Fatalf("STATUS completion = %q", response)
	}
	session.writeLine("a003 STATUS INBOX")
	if response := session.readLine(); !strings.HasPrefix(response, "a003 BAD ") {
		t.Fatalf("incomplete STATUS response = %q, want BAD", response)
	}
	session.writeLine("a004 STATUS INBOX (MESSAGES INVALID)")
	if response := session.readLine(); !strings.HasPrefix(response, "a004 BAD ") {
		t.Fatalf("invalid STATUS item response = %q, want BAD", response)
	}
	session.writeLine("a005 SELECT INBOX")
	readIMAPTaggedReply(session, "a005")
	session.writeLine("a006 STORE 1 BOGUS (\\Seen)")
	if response := session.readLine(); !strings.HasPrefix(response, "a006 BAD ") {
		t.Fatalf("unknown STORE operation response = %q, want BAD", response)
	}
	session.writeLine("a007 STORE 1 +FLAGS")
	if response := session.readLine(); !strings.HasPrefix(response, "a007 BAD ") {
		t.Fatalf("incomplete STORE response = %q, want BAD", response)
	}
}

func TestIMAPSelectListCreateAndMailboxResponses(t *testing.T) {
	server := testIMAPSessionServer(t)
	first, err := server.Store.Deliver("alice", []byte("Subject: first\r\n\r\nfirst\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.Store.Deliver("alice", []byte("Subject: second\r\n\r\nsecond\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Store.SetFlags("alice", first, map[byte]bool{'S': true}); err != nil {
		t.Fatal(err)
	}
	if err := server.Store.Ensure("alice/Projects.Child"); err != nil {
		t.Fatal(err)
	}
	session := startIMAPTestSession(t, server)
	session.login()
	session.writeLine("a002 SELECT INBOX")
	selectLines := readIMAPTaggedReply(session, "a002")
	if !slices.Contains(selectLines, `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft \Recent)`) {
		t.Fatalf("SELECT response lacks FLAGS: %v", selectLines)
	}
	if !slices.Contains(selectLines, `* OK [PERMANENTFLAGS (\Answered \Flagged \Deleted \Seen \Draft)] permanent flags`) {
		t.Fatalf("SELECT response lacks PERMANENTFLAGS: %v", selectLines)
	}
	if !slices.Contains(selectLines, "* OK [UNSEEN 2] first unseen message") {
		t.Fatalf("SELECT response lacks first unseen sequence: %v", selectLines)
	}
	session.writeLine("a003 EXAMINE INBOX")
	examineLines := readIMAPTaggedReply(session, "a003")
	if !slices.Contains(examineLines, "* OK [PERMANENTFLAGS ()] permanent flags") {
		t.Fatalf("EXAMINE response lacks read-only PERMANENTFLAGS: %v", examineLines)
	}
	session.writeLine(`a004 LIST "" ""`)
	if response := session.readLine(); response != `* LIST (\Noselect) "." ""` {
		t.Fatalf(`LIST empty pattern response = %q`, response)
	}
	if response := session.readLine(); response != "a004 OK LIST completed" {
		t.Fatalf("LIST empty pattern completion = %q", response)
	}
	session.writeLine(`a005 LIST "Projects." "%"`)
	if response := session.readLine(); response != `* LIST (\HasNoChildren) "." "Projects.Child"` {
		t.Fatalf("LIST reference response = %q", response)
	}
	if response := session.readLine(); response != "a005 OK LIST completed" {
		t.Fatalf("LIST reference completion = %q", response)
	}
	session.writeLine(`a006 CREATE "Projects.Child"`)
	if response := session.readLine(); !strings.HasPrefix(response, "a006 NO [ALREADYEXISTS]") {
		t.Fatalf("CREATE existing mailbox response = %q, want ALREADYEXISTS", response)
	}
}

func TestIMAPUIDNEXTDoesNotDecreaseAfterExpunge(t *testing.T) {
	server := testIMAPSessionServer(t)
	if _, err := server.Store.Deliver("alice", []byte("Subject: first\r\n\r\nfirst\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Store.Deliver("alice", []byte("Subject: second\r\n\r\nsecond\r\n")); err != nil {
		t.Fatal(err)
	}
	messages, err := server.Store.List("alice")
	if err != nil || len(messages) != 2 {
		t.Fatalf("messages = %#v error=%v", messages, err)
	}
	if err := server.Store.DeleteFrom("alice", messages[1]); err != nil {
		t.Fatal(err)
	}
	session := startIMAPTestSession(t, server)
	session.login()
	session.writeLine("a002 SELECT INBOX")
	selectLines := readIMAPTaggedReply(session, "a002")
	if !slices.Contains(selectLines, "* OK [UIDNEXT 3] next uid") {
		t.Fatalf("UIDNEXT moved backwards after deleting newest message: %v", selectLines)
	}
}

func TestIMAPUIDVALIDITYChangesWhenMailboxIsRecreated(t *testing.T) {
	server := testIMAPSessionServer(t)
	if err := server.Store.Ensure("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	session := startIMAPTestSession(t, server)
	session.login()
	session.writeLine("a002 SELECT Projects")
	firstSelect := readIMAPTaggedReply(session, "a002")
	firstValidity := imapResponseValue(firstSelect, "UIDVALIDITY")
	if firstValidity == "" {
		t.Fatalf("initial SELECT has no UIDVALIDITY: %v", firstSelect)
	}
	if err := server.Store.DeleteMailbox("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	if err := server.Store.Ensure("alice/Projects"); err != nil {
		t.Fatal(err)
	}
	session.writeLine("a003 SELECT Projects")
	secondSelect := readIMAPTaggedReply(session, "a003")
	secondValidity := imapResponseValue(secondSelect, "UIDVALIDITY")
	if secondValidity == "" || secondValidity == firstValidity {
		t.Fatalf("UIDVALIDITY did not change after recreation: first=%q second=%q responses=%v", firstValidity, secondValidity, secondSelect)
	}
}

func imapResponseValue(lines []string, responseCode string) string {
	for _, line := range lines {
		prefix := "* OK [" + responseCode + " "
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSuffix(strings.TrimPrefix(line, prefix), "] mailbox selected")
		}
	}
	return ""
}

func TestIMAPAppendAndCopyMissingMailboxReturnTryCreate(t *testing.T) {
	server := testIMAPSessionServer(t)
	if _, err := server.Store.Deliver("alice", []byte("Subject: source\r\n\r\nsource\r\n")); err != nil {
		t.Fatal(err)
	}
	session := startIMAPTestSession(t, server)
	session.login()
	session.writeLine("a002 SELECT INBOX")
	readIMAPTaggedReply(session, "a002")
	message := []byte("Subject: append\r\n\r\nappend\r\n")
	session.writeLine(fmt.Sprintf("a003 APPEND Missing {%d}", len(message)))
	if response := session.readLine(); response != "+ Ready for literal data" {
		t.Fatalf("APPEND continuation = %q", response)
	}
	if _, err := io.WriteString(session.conn, string(message)+"\r\n"); err != nil {
		t.Fatal(err)
	}
	if response := session.readLine(); !strings.HasPrefix(response, "a003 NO [TRYCREATE]") {
		t.Fatalf("APPEND missing mailbox response = %q, want TRYCREATE", response)
	}
	session.writeLine("a004 COPY 1 Missing")
	if response := session.readLine(); !strings.HasPrefix(response, "a004 NO [TRYCREATE]") {
		t.Fatalf("COPY missing mailbox response = %q, want TRYCREATE", response)
	}
	if exists, err := server.Store.MailboxExists("alice/Missing"); err != nil || exists {
		t.Fatal("APPEND or COPY created the missing destination mailbox")
	}
}

func TestIMAPAppendAppliesInternalDate(t *testing.T) {
	server := testIMAPSessionServer(t)
	session := startIMAPTestSession(t, server)
	session.login()
	message := []byte("Subject: dated append\r\n\r\nbody\r\n")
	session.writeLine(fmt.Sprintf(`a002 APPEND INBOX "18-Oct-2026 09:51:00 +0000" {%d}`, len(message)))
	if response := session.readLine(); response != "+ Ready for literal data" {
		t.Fatalf("APPEND continuation = %q", response)
	}
	if _, err := io.WriteString(session.conn, string(message)+"\r\n"); err != nil {
		t.Fatal(err)
	}
	if response := session.readLine(); !strings.HasPrefix(response, "a002 OK [APPENDUID ") {
		t.Fatalf("APPEND response = %q", response)
	}
	messages, err := server.Store.List("alice")
	if err != nil || len(messages) != 1 {
		t.Fatalf("appended messages = %#v error=%v", messages, err)
	}
	want := time.Date(2026, time.October, 18, 9, 51, 0, 0, time.UTC)
	if !messages[0].InternalDate.Equal(want) {
		t.Fatalf("APPEND INTERNALDATE = %s, want %s", messages[0].InternalDate, want)
	}
}

func TestIMAPRenameINBOXMovesMessagesToNewMailbox(t *testing.T) {
	server := testIMAPSessionServer(t)
	if _, err := server.Store.Deliver("alice", []byte("Subject: inbox\r\n\r\nbody\r\n")); err != nil {
		t.Fatal(err)
	}
	session := startIMAPTestSession(t, server)
	session.login()
	session.writeLine("a002 RENAME INBOX Archive")
	if response := session.readLine(); !strings.HasPrefix(response, "a002 OK ") {
		t.Fatalf("RENAME INBOX response = %q", response)
	}
	archived, err := server.Store.List("alice/Archive")
	if err != nil || len(archived) != 1 {
		t.Fatalf("renamed INBOX messages = %#v error=%v", archived, err)
	}
	inbox, err := server.Store.List("alice")
	if err != nil || len(inbox) != 0 {
		t.Fatalf("INBOX after rename = %#v error=%v", inbox, err)
	}
}

func TestCopyMessagesAtomicallyRollsBackPartialCopy(t *testing.T) {
	source := []maildir.Message{{Filename: "first"}, {Filename: "second"}}
	destination := make(map[string]bool)
	var removed []string
	calls := 0
	_, err := copyMessagesAtomically(source, func(message maildir.Message) (maildir.Message, error) {
		calls++
		copy := maildir.Message{Filename: "copy-" + message.Filename, Path: "/copy/" + message.Filename}
		destination[copy.Filename] = true
		if calls == 2 {
			return copy, errors.New("injected second-copy failure")
		}
		return copy, nil
	}, func(message maildir.Message) error {
		removed = append(removed, message.Filename)
		delete(destination, message.Filename)
		return nil
	})
	if err == nil {
		t.Fatal("copyMessagesAtomically succeeded after an injected failure")
	}
	if len(destination) != 0 {
		t.Fatalf("destination retained partially copied messages: %v", destination)
	}
	if !slices.Equal(removed, []string{"copy-second", "copy-first"}) {
		t.Fatalf("rollback order = %v", removed)
	}
}

func TestIMAPClosesAfterOverlongUnauthenticatedLine(t *testing.T) {
	session := startIMAPTestSession(t, testIMAPSessionServer(t))
	writeDone := make(chan error, 1)
	go func() {
		_, err := io.WriteString(session.conn, strings.Repeat("X", maxUnauthenticatedIMAPLineBytes+1)+"\r\n")
		writeDone <- err
	}()
	if response := session.readLine(); !strings.HasPrefix(response, "* BYE ") {
		t.Fatalf("overlong command response = %q, want BYE", response)
	}
	_ = <-writeDone
	if _, err := session.reader.ReadString('\n'); err == nil {
		t.Fatal("connection remained open after an overlong line")
	}
}

func TestIMAPRejectsOversizedAppendLiteral(t *testing.T) {
	for _, test := range []struct {
		name             string
		nonSynchronizing bool
	}{
		{name: "synchronizing"},
		{name: "non-synchronizing", nonSynchronizing: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := startIMAPTestSession(t, testIMAPSessionServer(t))
			session.login()
			suffix := ""
			if test.nonSynchronizing {
				suffix = "+"
			}
			session.writeLine(fmt.Sprintf("a002 APPEND INBOX {%d%s}", maxAppendLiteralBytes+1, suffix))
			if response := session.readLine(); !strings.HasPrefix(response, "a002 NO [TOOBIG]") {
				t.Fatalf("oversized APPEND response = %q, want NO [TOOBIG]", response)
			}
			if test.nonSynchronizing {
				if _, err := session.reader.ReadString('\n'); err == nil {
					t.Fatal("connection remained open after non-synchronizing oversized literal")
				}
				return
			}
			session.writeLine("a003 NOOP")
			if response := session.readLine(); response != "a003 OK NOOP completed" {
				t.Fatalf("NOOP after rejected synchronizing literal = %q", response)
			}
		})
	}
}

func TestListenSupportsPlainAndTLS(t *testing.T) {
	tests := []struct {
		name   string
		config func(*testing.T) *tls.Config
	}{
		{name: "plain", config: func(*testing.T) *tls.Config { return nil }},
		{name: "TLS", config: testTLSConfig},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			listener, err := listen("127.0.0.1:0", test.config(t))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
		})
	}
}

func TestIMAPAuthenticationResponseDelayIsBounded(t *testing.T) {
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
	}
	var response string
	start := time.Now()
	authenticated, err := server.authenticateSession(
		"a001",
		"alice@example.test",
		"wrong",
		&session{},
		func(format string, args ...any) error {
			response = fmt.Sprintf(format, args...)
			return nil
		},
		"LOGIN",
		true,
		limiter.NewConnection("imap", "192.0.2.41:1143"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if authenticated {
		t.Fatal("invalid credentials authenticated")
	}
	if elapsed := time.Since(start); elapsed < 5*time.Millisecond || elapsed >= 80*time.Millisecond {
		t.Fatalf("authentication response delay = %v, want at least 5ms and below 80ms", elapsed)
	}
	if response != "a001 NO [AUTHENTICATIONFAILED] invalid credentials" {
		t.Fatalf("authentication response = %q", response)
	}
}

func TestUIDCommandReturnsOneResponseWhenNotAuthenticated(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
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

	if greeting := readLine(); !strings.HasPrefix(greeting, "* OK") {
		t.Fatalf("greeting = %q", greeting)
	}
	writeLine("a001 UID SEARCH ALL")
	if response := readLine(); response != "a001 NO authenticate first" {
		t.Fatalf("unauthenticated UID response = %q", response)
	}
	writeLine("a002 LOGOUT")
	if response := readLine(); response != "* BYE logging out" {
		t.Fatalf("logout greeting after UID response = %q", response)
	}
	if response := readLine(); response != "a002 OK LOGOUT completed" {
		t.Fatalf("logout completion after UID response = %q", response)
	}
}

func TestIMAPGreetingIncludesVersion(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname: "mail.example.test",
		Version:  "v1.2.3-test",
		Store:    store,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go server.handle(context.Background(), serverConn)

	reader := bufio.NewReader(clientConn)
	greeting, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimRight(greeting, "\r\n"); got != "* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR NAMESPACE ID IDLE UIDPLUS LOGINDISABLED] mail.example.test MyMail IMAP4rev1 ready (version v1.2.3-test)" {
		t.Fatalf("greeting = %q", got)
	}
}

func TestIMAPStartTLS(t *testing.T) {
	username := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname:        "mail.example.test",
		StartTLSConfig:  testTLSConfig(t),
		RequireSTARTTLS: true,
		Store:           store,
		Resolve:         func(login string) (string, bool) { return username, login == username },
		Authenticate: func(login, password string) bool {
			return login == username && password == "changeit"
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

	if greeting := readLine(); !strings.HasPrefix(greeting, "* OK") {
		t.Fatalf("greeting = %q", greeting)
	}
	writeLine("a001 CAPABILITY")
	capabilities := readLine()
	if !strings.Contains(capabilities, "STARTTLS") || strings.Contains(capabilities, "AUTH=PLAIN") || !strings.HasPrefix(readLine(), "a001 OK") {
		t.Fatalf("plaintext capabilities = %q", capabilities)
	}
	writeLine(fmt.Sprintf("a002 LOGIN %s changeit", username))
	if response := readLine(); !strings.HasPrefix(response, "a002 NO [PRIVACYREQUIRED]") {
		t.Fatalf("plaintext LOGIN response = %q", response)
	}
	writeLine("a003 STARTTLS")
	if response := readLine(); response != "a003 OK Begin TLS negotiation now" {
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
	writeTLSLine("a004 CAPABILITY")
	secureCapabilities := readLine()
	if strings.Contains(secureCapabilities, "STARTTLS") || !strings.Contains(secureCapabilities, "AUTH=PLAIN") || !strings.HasPrefix(readLine(), "a004 OK") {
		t.Fatalf("TLS capabilities = %q", secureCapabilities)
	}
	writeTLSLine(fmt.Sprintf("a005 LOGIN %s changeit", username))
	if response := readLine(); !strings.HasPrefix(response, "a005 OK") {
		t.Fatalf("TLS LOGIN response = %q", response)
	}
}

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	server := httptest.NewTLSServer(nil)
	config := server.TLS.Clone()
	server.Close()
	return config
}

func TestHandleAuthenticatePlain(t *testing.T) {
	testUser := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(username string) (string, bool) {
			return testUser, strings.EqualFold(username, testUser)
		},
		Authenticate: func(username, password string) bool {
			return username == testUser && password == "changeit"
		},
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.handle(ctx, serverConn)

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
		if _, writeErr := fmt.Fprintf(clientConn, "%s\r\n", line); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	if greeting := readLine(); greeting != "* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR NAMESPACE ID IDLE UIDPLUS AUTH=PLAIN AUTH=LOGIN] mail.example.test MyMail IMAP4rev1 ready (version devel)" {
		t.Fatalf("greeting = %q", greeting)
	}
	writeLine("a001 AUTHENTICATE PLAIN")
	if challenge := readLine(); challenge != "+ " {
		t.Fatalf("challenge = %q", challenge)
	}
	response := base64.StdEncoding.EncodeToString([]byte("\x00" + testUser + "\x00changeit"))
	writeLine(response)
	if result := readLine(); !strings.HasPrefix(result, "a001 OK") {
		t.Fatalf("authentication result = %q", result)
	}
	if !strings.Contains(logs.String(), "command=AUTHENTICATE") {
		t.Fatalf("authentication action was not logged: %q", logs.String())
	}
	if strings.Contains(logs.String(), response) || strings.Contains(logs.String(), "changeit") {
		t.Fatalf("authentication secret was logged: %q", logs.String())
	}
}

func TestIdleReportsNewMessages(t *testing.T) {
	testUser := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(username string) (string, bool) {
			return testUser, strings.EqualFold(username, testUser)
		},
		Authenticate: func(username, password string) bool {
			return username == testUser && password == "changeit"
		},
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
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
		if _, writeErr := fmt.Fprintf(clientConn, "%s\r\n", line); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	if greeting := readLine(); !strings.HasPrefix(greeting, "* OK") {
		t.Fatalf("greeting = %q", greeting)
	}
	writeLine(fmt.Sprintf("a001 LOGIN %s changeit", testUser))
	if result := readLine(); !strings.HasPrefix(result, "a001 OK") || !strings.Contains(result, " IDLE ") {
		t.Fatalf("login result = %q", result)
	}
	writeLine("a002 SELECT INBOX")
	for {
		if line := readLine(); strings.HasPrefix(line, "a002 ") {
			break
		}
	}
	writeLine("a003 IDLE")
	if result := readLine(); result != "+ idling" {
		t.Fatalf("idle result = %q", result)
	}
	if _, err := store.Deliver(testUser, []byte("Subject: idle\r\n\r\nmessage\r\n")); err != nil {
		t.Fatal(err)
	}
	if messages, err := store.List(testUser); err != nil || len(messages) != 1 {
		t.Fatalf("delivered messages = %d, error = %v", len(messages), err)
	}
	if err := clientConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	line, readErr := reader.ReadString('\n')
	if readErr != nil || strings.TrimRight(line, "\r\n") != "* 1 EXISTS" {
		t.Fatalf("idle update = %q, error = %v, logs = %q", strings.TrimRight(line, "\r\n"), readErr, logs.String())
	}
	if recent := readLine(); recent != "* 1 RECENT" {
		t.Fatalf("idle recent update = %q", recent)
	}
	messages, listErr := store.List(testUser)
	if listErr != nil || len(messages) != 1 || messages[0].Flags['S'] {
		t.Fatalf("delivered message flags = %#v, error = %v; want unread", messages, listErr)
	}
	if err := clientConn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	writeLine("DONE")
	if result := readLine(); result != "a003 OK IDLE terminated" {
		t.Fatalf("idle completion = %q", result)
	}
	if _, err := store.Deliver(testUser, []byte("Subject: idle before command\r\n\r\nmessage\r\n")); err != nil {
		t.Fatal(err)
	}
	writeLine("a004 IDLE")
	if result := readLine(); result != "+ idling" {
		t.Fatalf("second idle result = %q", result)
	}
	if exists := readLine(); exists != "* 2 EXISTS" {
		t.Fatalf("idle catch-up exists = %q", exists)
	}
	if recent := readLine(); recent != "* 2 RECENT" {
		t.Fatalf("idle catch-up recent = %q", recent)
	}
	writeLine("DONE")
	if result := readLine(); result != "a004 OK IDLE terminated" {
		t.Fatalf("second idle completion = %q", result)
	}
}

func TestIdleReportsFlagChanges(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: flag change\r\n\r\nmessage\r\n")); err != nil {
		t.Fatal(err)
	}
	before, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetFlags("alice", before[0], map[byte]bool{'S': true}); err != nil {
		t.Fatal(err)
	}
	after, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	var responses []string
	err = writeIdleChanges(func(format string, args ...any) error {
		responses = append(responses, fmt.Sprintf(format, args...))
		return nil
	}, idleMessagesByUID(before), after)
	if err != nil {
		t.Fatal(err)
	}
	if len(responses) != 1 || responses[0] != fmt.Sprintf("* 1 FETCH (UID %d FLAGS (\\Seen))", before[0].UID) {
		t.Fatalf("idle flag responses = %#v", responses)
	}
}

func TestIMAPActionLoggingRedactsCredentials(t *testing.T) {
	testUser := testUsername(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))

	encodedCredentials := base64.StdEncoding.EncodeToString([]byte("\x00" + testUser + "\x00changeit"))
	logger.Info("IMAP action", "remote_addr", "127.0.0.1:12345", "tag", "a001", "command", "LOGIN", "arguments", imapLogArguments("LOGIN", []string{testUser, "changeit"}), "username", "", "mailbox", "", "authenticated", false, "selected", false, "readonly", false)
	logger.Info("IMAP action", "remote_addr", "127.0.0.1:12345", "tag", "a002", "command", "AUTHENTICATE", "arguments", imapLogArguments("AUTHENTICATE", []string{"PLAIN", encodedCredentials}), "username", "", "mailbox", "", "authenticated", false, "selected", false, "readonly", false)

	output := logs.String()
	if !strings.Contains(output, "command=LOGIN") || !strings.Contains(output, "command=AUTHENTICATE") {
		t.Fatalf("action logs = %q", output)
	}
	for _, secret := range []string{"changeit", "AGtwcmF0dABjaGFuZ2VpdA=="} {
		if strings.Contains(output, secret) {
			t.Fatalf("action logs contain secret %q: %q", secret, output)
		}
	}
	if !strings.Contains(output, fmt.Sprintf("arguments=\"[%s [REDACTED]]\"", testUser)) {
		t.Fatalf("LOGIN arguments were not redacted: %q", output)
	}
	if !strings.Contains(output, "arguments=\"[PLAIN [REDACTED]]\"") {
		t.Fatalf("AUTHENTICATE arguments were not redacted: %q", output)
	}
}

func TestHandleAppendLiteral(t *testing.T) {
	testUser := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(username string) (string, bool) {
			return testUser, strings.EqualFold(username, testUser)
		},
		Authenticate: func(username, password string) bool {
			return username == testUser && password == "changeit"
		},
		Logger: slog.Default(),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.handle(ctx, serverConn)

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
		if _, writeErr := fmt.Fprintf(clientConn, "%s\r\n", line); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	if greeting := readLine(); !strings.HasPrefix(greeting, "* OK") {
		t.Fatalf("greeting = %q", greeting)
	}
	writeLine(fmt.Sprintf("a001 LOGIN %s changeit", testUser))
	if result := readLine(); !strings.HasPrefix(result, "a001 OK") {
		t.Fatalf("login result = %q", result)
	}
	validity, _, err := store.UIDState(testUser)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("From: sender@example.test\r\nSubject: copied\r\n\r\nhello\r\n")
	writeLine(fmt.Sprintf("a002 APPEND INBOX (\\Seen) \"18-Oct-2026 09:51:00 +0000\" {%d}", len(message)))
	if response := readLine(); response != "+ Ready for literal data" {
		t.Fatalf("literal response = %q", response)
	}
	if _, err := clientConn.Write(append(append([]byte(nil), message...), '\r', '\n')); err != nil {
		t.Fatal(err)
	}
	if result := readLine(); result != fmt.Sprintf("a002 OK [APPENDUID %d 1] APPEND completed", validity) {
		t.Fatalf("append result = %q", result)
	}
	secondMessage := []byte("From: second@example.test\r\nSubject: copied second\r\n\r\nsecond body\r\n")
	writeLine(fmt.Sprintf("a003 APPEND INBOX {%d}", len(secondMessage)))
	if response := readLine(); response != "+ Ready for literal data" {
		t.Fatalf("second literal response = %q", response)
	}
	if _, err := clientConn.Write(append(append([]byte(nil), secondMessage...), '\r', '\n')); err != nil {
		t.Fatal(err)
	}
	if result := readLine(); result != fmt.Sprintf("a003 OK [APPENDUID %d 2] APPEND completed", validity) {
		t.Fatalf("second append result = %q", result)
	}
	writeLine("")
	writeLine("a004 NOOP")
	if result := readLine(); result != "a004 OK NOOP completed" {
		t.Fatalf("post-append NOOP result = %q", result)
	}

	messages, err := store.List(testUser)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 2 {
		t.Fatalf("stored messages = %d, want 2", len(messages))
	}
	data, err := store.Read(messages[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(message) {
		t.Fatalf("stored message = %q, want %q", data, message)
	}
	if !messages[0].Flags['S'] {
		t.Fatalf("stored message flags = %#v, want Seen", messages[0].Flags)
	}
	secondData, err := store.Read(messages[1])
	if err != nil {
		t.Fatal(err)
	}
	if string(secondData) != string(secondMessage) {
		t.Fatalf("second stored message = %q, want %q", secondData, secondMessage)
	}
}

func TestHandleAppendVisibleThroughUIDRefresh(t *testing.T) {
	testUser := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(username string) (string, bool) {
			return testUser, strings.EqualFold(username, testUser)
		},
		Authenticate: func(username, password string) bool {
			return username == testUser && password == "changeit"
		},
		Logger: slog.Default(),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.handle(ctx, serverConn)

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
		if _, writeErr := fmt.Fprintf(clientConn, "%s\r\n", line); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	if greeting := readLine(); !strings.HasPrefix(greeting, "* OK") {
		t.Fatalf("greeting = %q", greeting)
	}
	writeLine(fmt.Sprintf("a001 LOGIN %s changeit", testUser))
	if result := readLine(); !strings.HasPrefix(result, "a001 OK") {
		t.Fatalf("login result = %q", result)
	}
	writeLine("a002 SELECT INBOX")
	for {
		if line := readLine(); strings.HasPrefix(line, "a002 ") {
			break
		}
	}

	message := []byte("From: sender@example.test\r\nSubject: copied\r\n\r\nhello\r\n")
	writeLine(fmt.Sprintf("a003 APPEND INBOX {%d}", len(message)))
	if response := readLine(); response != "+ Ready for literal data" {
		t.Fatalf("literal response = %q", response)
	}
	if _, err := clientConn.Write(append(append([]byte(nil), message...), '\r', '\n')); err != nil {
		t.Fatal(err)
	}
	if response := readLine(); response != "* 1 EXISTS" {
		t.Fatalf("append exists response = %q", response)
	}
	if result := readLine(); !strings.HasPrefix(result, "a003 OK") {
		t.Fatalf("append result = %q", result)
	}

	writeLine("a004 UID SEARCH ALL")
	if result := readLine(); result != "* SEARCH 1" {
		t.Fatalf("UID search result = %q", result)
	}
	if result := readLine(); !strings.HasPrefix(result, "a004 OK") {
		t.Fatalf("UID search completion = %q", result)
	}
	if _, err := store.Deliver(testUser, []byte("From: second@example.test\r\nSubject: delivered\r\n\r\nsecond\r\n")); err != nil {
		t.Fatal(err)
	}
	writeLine("a004b UID SEARCH UID 2:*")
	if result := readLine(); result != "* 2 EXISTS" {
		t.Fatalf("UID search refresh = %q", result)
	}
	if result := readLine(); result != "* SEARCH 2" {
		t.Fatalf("UID range search result = %q", result)
	}
	if result := readLine(); !strings.HasPrefix(result, "a004b OK") {
		t.Fatalf("UID range search completion = %q", result)
	}

	writeLine("a005 UID FETCH 1 (UID BODY.PEEK[])")
	fetch := readLine()
	if !strings.Contains(fetch, "UID 1") {
		t.Fatalf("UID fetch result = %q", fetch)
	}
	fetched := make([]byte, len(message))
	if _, err := io.ReadFull(reader, fetched); err != nil {
		t.Fatal(err)
	}
	if string(fetched) != string(message) {
		t.Fatalf("fetched message = %q, want %q", fetched, message)
	}
	if closing := readLine(); closing != ")" {
		t.Fatalf("UID fetch closing response = %q", closing)
	}
	if result := readLine(); !strings.HasPrefix(result, "a005 OK") {
		t.Fatalf("UID fetch completion = %q", result)
	}

	writeLine("a006 UID STORE 1 +FLAGS (\\Seen)")
	if result := readLine(); result != "* 1 FETCH (UID 1 FLAGS (\\Seen))" {
		t.Fatalf("UID STORE set response = %q", result)
	}
	if result := readLine(); !strings.HasPrefix(result, "a006 OK STORE") {
		t.Fatalf("UID STORE set completion = %q", result)
	}

	writeLine("a007 UID STORE 1 -FLAGS (\\Seen)")
	if result := readLine(); result != "* 1 FETCH (UID 1 FLAGS ())" {
		t.Fatalf("UID STORE clear response = %q", result)
	}
	if result := readLine(); !strings.HasPrefix(result, "a007 OK STORE") {
		t.Fatalf("UID STORE clear completion = %q", result)
	}
	messages, err := store.List(testUser)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 2 || messages[0].Flags['S'] {
		t.Fatalf("stored messages after UID STORE = %#v, want two messages with the first unread", messages)
	}
}

func TestUIDFetchKeepsUIDForNewMessageWhenDateOrderChanges(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.Deliver("alice", []byte("Subject: first\r\n\r\nfirst\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.List("alice"); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(first.Path, future, future); err != nil {
		t.Fatal(err)
	}
	second, err := store.Deliver("alice", []byte("Subject: second\r\n\r\nsecond\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	state := &session{authenticated: true, selected: true, mailbox: "alice"}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	server.fetch("a001", []string{"2", "(UID BODY.PEEK[])"}, state, writer, true)
	if got := output.String(); !strings.Contains(got, "second") || strings.Contains(got, "first") {
		t.Fatalf("UID 2 fetch = %q; want the newly delivered message %q", got, second.Filename)
	}
}

func TestSequenceFetchKeepsUIDWhenDateOrderChanges(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.Deliver("alice", []byte("Subject: first\r\n\r\nfirst\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.List("alice"); err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	state := &session{authenticated: true, selected: true, mailbox: "alice"}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	server.fetch("a001", []string{"1", "(UID)"}, state, writer, false)
	if got := output.String(); !strings.Contains(got, "UID 1") {
		t.Fatalf("initial sequence fetch = %q; want UID 1", got)
	}
	output.Reset()

	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(first.Path, future, future); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: second\r\n\r\nsecond\r\n")); err != nil {
		t.Fatal(err)
	}
	server.fetch("a002", []string{"1", "(UID)"}, state, writer, false)
	if got := output.String(); !strings.Contains(got, "UID 1") {
		t.Fatalf("sequence fetch after date change = %q; want original UID 1", got)
	}
}

func TestSequenceFetchUsesSelectedSessionOrder(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: first\r\n\r\nfirst\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: second\r\n\r\nsecond\r\n")); err != nil {
		t.Fatal(err)
	}
	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	state := &session{
		authenticated: true,
		selected:      true,
		mailbox:       "alice",
		sequence:      []uint32{messages[1].UID, messages[0].UID},
		sequenceReady: true,
	}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	server.fetch("a001", []string{"1", "(UID)"}, state, writer, false)
	if got := output.String(); !strings.Contains(got, fmt.Sprintf("UID %d", messages[1].UID)) {
		t.Fatalf("sequence fetch = %q; want selected-session UID %d", got, messages[1].UID)
	}
}

func TestSequenceFetchNotifiesExternalExpungeBeforeRemapping(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: first\r\n\r\nfirst\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: second\r\n\r\nsecond\r\n")); err != nil {
		t.Fatal(err)
	}
	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	state := &session{
		authenticated: true,
		selected:      true,
		mailbox:       "alice",
		sequence:      []uint32{messages[0].UID, messages[1].UID},
		sequenceReady: true,
	}
	if err := store.DeleteFrom("alice", messages[0]); err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	var output bytes.Buffer
	server.fetch("a001", []string{"1", "(UID)"}, state, bufio.NewWriter(&output), false)
	got := output.String()
	if strings.Contains(got, "EXPUNGE") {
		t.Fatalf("sequence fetch = %q; did not want EXPUNGE while sequence is referenced", got)
	}
	if strings.Contains(got, "* 1 FETCH") {
		t.Fatalf("sequence fetch = %q; did not want a remapped FETCH", got)
	}
	current, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	var changes []string
	if _, err, _ := syncSequenceAndNotify(state, current, func(format string, args ...any) error {
		changes = append(changes, fmt.Sprintf(format, args...))
		return nil
	}, true); err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0] != "* 1 EXPUNGE" {
		t.Fatalf("deferred sequence refresh = %#v; want one EXPUNGE", changes)
	}
	if len(state.sequence) != 1 || state.sequence[0] != messages[1].UID {
		t.Fatalf("sequence after deferred refresh = %#v; want UID %d", state.sequence, messages[1].UID)
	}
}

func TestSequenceFetchNotifiesExternalAppendBeforeFetching(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: first\r\n\r\nfirst\r\n")); err != nil {
		t.Fatal(err)
	}
	firstMessages, err := store.List("alice")
	if err != nil || len(firstMessages) != 1 {
		t.Fatalf("first messages = %#v, error = %v", firstMessages, err)
	}
	state := &session{
		authenticated: true,
		selected:      true,
		mailbox:       "alice",
		exists:        1,
		sequence:      []uint32{firstMessages[0].UID},
		sequenceReady: true,
	}
	if _, err := store.Deliver("alice", []byte("Subject: second\r\n\r\nsecond\r\n")); err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	var output bytes.Buffer
	server.fetch("a001", []string{"1:*", "(FLAGS)"}, state, bufio.NewWriter(&output), false)
	got := output.String()
	exists := strings.Index(got, "* 2 EXISTS")
	fetch := strings.Index(got, "* 2 FETCH")
	if exists < 0 || fetch < 0 || exists > fetch {
		t.Fatalf("sequence fetch after external append = %q; want EXISTS before sequence 2 FETCH", got)
	}
}

func TestFetchPartialItemsSeenMacrosAndBadEmptyList(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("From: sender@example.test\r\nSubject: fetch test\r\n\r\nbody-0123456789\r\n")
	if _, err := store.Deliver("alice", message); err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	state := &session{authenticated: true, selected: true, mailbox: "alice"}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	fetch := func(args []string) string {
		t.Helper()
		output.Reset()
		server.fetch("a001", args, state, writer, false)
		return output.String()
	}

	partial := fetch([]string{"1", "BODY.PEEK[]<0.10>"})
	if !strings.Contains(partial, "BODY[]<0> {10}\r\nFrom: send") || strings.Contains(partial, "body-0123456789") {
		t.Fatalf("partial FETCH response = %q", partial)
	}
	messages, err := store.List("alice")
	if err != nil || len(messages) != 1 || messages[0].Flags['S'] {
		t.Fatalf("PEEK partial changed \\Seen: messages=%#v error=%v", messages, err)
	}

	header := fetch([]string{"1", "BODY[HEADER]"})
	if !strings.Contains(header, "FLAGS (\\Seen") || !strings.Contains(header, "BODY[HEADER]") {
		t.Fatalf("BODY[HEADER] response did not include implicit Seen flag: %q", header)
	}
	messages, err = store.List("alice")
	if err != nil || len(messages) != 1 || !messages[0].Flags['S'] {
		t.Fatalf("BODY[HEADER] did not set Seen: messages=%#v error=%v", messages, err)
	}

	size := fetch([]string{"1", "RFC822.SIZE"})
	if strings.Contains(size, "FLAGS") || strings.Contains(size, "INTERNALDATE") || strings.Contains(size, "BODY[") || !strings.Contains(size, "RFC822.SIZE") {
		t.Fatalf("RFC822.SIZE returned unrequested items: %q", size)
	}
	all := fetch([]string{"1", "ALL"})
	if !strings.Contains(all, "ENVELOPE") || !strings.Contains(all, "RFC822.SIZE") || !strings.Contains(all, "INTERNALDATE") || strings.Contains(all, "BODY[") {
		t.Fatalf("ALL macro response = %q", all)
	}
	fast := fetch([]string{"1", "FAST"})
	if !strings.Contains(fast, "FLAGS") || !strings.Contains(fast, "RFC822.SIZE") || !strings.Contains(fast, "INTERNALDATE") || strings.Contains(fast, "ENVELOPE") {
		t.Fatalf("FAST macro response = %q", fast)
	}
	body := fetch([]string{"1", "BODY"})
	if !strings.Contains(body, `BODY ("TEXT" "PLAIN"`) || strings.Contains(body, "BODYSTRUCTURE") {
		t.Fatalf("BODY fetch response = %q", body)
	}
	if response := fetch([]string{"1"}); !strings.HasPrefix(response, "a001 BAD ") {
		t.Fatalf("empty FETCH item list response = %q, want BAD", response)
	}
	if response := fetch([]string{"1", "()"}); !strings.HasPrefix(response, "a001 BAD ") {
		t.Fatalf("empty parenthesized FETCH item list response = %q, want BAD", response)
	}
}

func TestIMAPSearchGrammarSupportsFlagsLogicDatesAndHeaders(t *testing.T) {
	server := testIMAPSessionServer(t)
	store := server.Store
	first, err := store.Deliver("alice", []byte("From: sender@example.test\r\nTo: alice@example.test\r\nSubject: Alpha invoice\r\nX-Test: blue\r\nDate: Sun, 18 Oct 2026 15:19:34 +0000\r\n\r\nalpha body\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.Deliver("alice", []byte("From: other@example.test\r\nTo: alice@example.test\r\nSubject: Beta notice\r\nX-Test: green\r\nDate: Sun, 18 Oct 2026 15:19:34 +0000\r\n\r\nother body\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	third, err := store.Deliver("alice", []byte("From: third@example.test\r\nTo: alice@example.test\r\nSubject: Gamma report\r\nX-Test: blue\r\nDate: Sun, 18 Oct 2026 15:19:34 +0000\r\n\r\nbody needle\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	oldDate := time.Date(2025, time.December, 15, 12, 0, 0, 0, time.Local)
	if err := os.Chtimes(first.Path, oldDate, oldDate); err != nil {
		t.Fatal(err)
	}
	messages, err := store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range messages {
		if message.Filename == second.Filename {
			updated, err := store.SetFlags("alice", message, map[byte]bool{'S': true, 'D': true})
			if err != nil {
				t.Fatal(err)
			}
			second = updated
		}
	}
	messages, err = store.List("alice")
	if err != nil {
		t.Fatal(err)
	}
	sequenceFor := func(filenames ...string) string {
		wanted := make(map[string]bool, len(filenames))
		for _, filename := range filenames {
			wanted[filename] = true
		}
		var sequence []string
		for index, message := range messages {
			if wanted[message.Filename] {
				sequence = append(sequence, strconv.Itoa(index+1))
			}
		}
		return strings.Join(sequence, " ")
	}
	allUnseen := sequenceFor(first.Filename, third.Filename)
	undeleted := sequenceFor(first.Filename, third.Filename)
	seenNot := sequenceFor(first.Filename, third.Filename)
	fromOrSubject := sequenceFor(first.Filename, second.Filename)
	since := sequenceFor(second.Filename, third.Filename)
	needle := sequenceFor(third.Filename)
	alpha := sequenceFor(first.Filename)
	blueHeader := sequenceFor(first.Filename, third.Filename)

	session := startIMAPTestSession(t, server)
	session.login()
	session.writeLine("a002 SELECT INBOX")
	readIMAPTaggedReply(session, "a002")
	queries := []struct {
		criteria string
		want     string
	}{
		{criteria: "UNSEEN", want: allUnseen},
		{criteria: "UNDELETED", want: undeleted},
		{criteria: "OR FROM sender@example.test SUBJECT Beta", want: fromOrSubject},
		{criteria: "1:3 NOT SEEN", want: seenNot},
		{criteria: "SINCE 1-Jan-2026", want: since},
		{criteria: `BODY needle`, want: needle},
		{criteria: `TEXT Alpha`, want: alpha},
		{criteria: `HEADER X-Test blue`, want: blueHeader},
	}
	for index, query := range queries {
		tag := fmt.Sprintf("a%03d", index+3)
		session.writeLine(tag + " SEARCH " + query.criteria)
		if response := session.readLine(); response != "* SEARCH "+query.want {
			t.Errorf("SEARCH %s response = %q, want %q", query.criteria, response, "* SEARCH "+query.want)
		}
		if response := session.readLine(); !strings.HasPrefix(response, tag+" OK") {
			t.Errorf("SEARCH %s completion = %q", query.criteria, response)
		}
	}
	session.writeLine("a011 SEARCH CHARSET ISO-8859-1 ALL")
	if response := session.readLine(); !strings.HasPrefix(response, "a011 NO [BADCHARSET") {
		t.Fatalf("unsupported SEARCH charset response = %q, want BADCHARSET", response)
	}
}

func TestUIDFetchReturnsRequestedBodySections(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("From: sender@example.test\r\nTo: alice@example.test\r\nSubject: section test\r\n\r\nmessage body\r\n")); err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	state := &session{authenticated: true, selected: true, mailbox: "alice"}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	server.fetch("a001", []string{"1", "(UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)] BODY.PEEK[TEXT])"}, state, writer, true)
	got := output.String()
	if !strings.Contains(got, "BODY[HEADER.FIELDS (FROM SUBJECT)]") || strings.Contains(got, "BODY.PEEK[") || !strings.Contains(got, "From: sender@example.test\r\n") || !strings.Contains(got, "Subject: section test\r\n") {
		t.Fatalf("header fetch response = %q", got)
	}
	if strings.Contains(got, "To: alice@example.test\r\n") {
		t.Fatalf("header fetch returned an unrequested field: %q", got)
	}
	if !strings.Contains(got, "BODY[TEXT]") || !strings.Contains(got, "message body\r\n") {
		t.Fatalf("text fetch response = %q", got)
	}
	messages, err := store.List("alice")
	if err != nil || len(messages) != 1 || messages[0].Flags['S'] {
		t.Fatalf("PEEK fetch changed message flags = %#v, error = %v; want unread", messages, err)
	}
}

func TestUIDFetchReturnsEvolutionMessageMetadata(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("From: sender@example.test\r\nTo: alice@example.test\r\nDate: Sun, 18 Oct 2026 15:19:34 +0000\r\nSubject: Evolution metadata\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nmessage body\r\n")
	if _, err := store.Deliver("alice", message); err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	state := &session{authenticated: true, selected: true, mailbox: "alice"}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	server.fetch("a001", []string{"1", "(UID RFC822.SIZE FLAGS INTERNALDATE BODYSTRUCTURE ENVELOPE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT CONTENT-TYPE)])"}, state, writer, true)
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	got := output.String()
	for _, field := range []string{"RFC822.SIZE", "FLAGS", "INTERNALDATE", "BODYSTRUCTURE", "ENVELOPE", "BODY[HEADER.FIELDS (FROM SUBJECT CONTENT-TYPE)]"} {
		if !strings.Contains(got, field) {
			t.Fatalf("Evolution fetch response = %q; missing %s", got, field)
		}
	}
	for _, field := range []string{
		fmt.Sprintf("RFC822.SIZE %d", len(message)),
		`("TEXT" "PLAIN" ("CHARSET" "UTF-8")`,
		`"Evolution metadata"`,
		`NIL NIL "sender" "example.test"`,
	} {
		if !strings.Contains(got, field) {
			t.Fatalf("Evolution fetch response = %q; missing metadata %s", got, field)
		}
	}
}

func TestFetchEnvelopeKeepsValidMetadataWithMalformedUnrelatedHeader(t *testing.T) {
	message := []byte("From: sender@example.test\r\nX-Malformed\r\nSubject: rendered subject\r\n\r\nmessage body\r\n")
	envelope := fetchEnvelope(message)
	if !strings.Contains(envelope, `"rendered subject"`) || !strings.Contains(envelope, `NIL NIL "sender" "example.test"`) {
		t.Fatalf("ENVELOPE = %s; want valid Subject and From values", envelope)
	}
}

func TestFetchBodyStructureKeepsMIMEMetadataWithMalformedUnrelatedHeader(t *testing.T) {
	message := []byte("From: sender@example.test\r\nX-Malformed\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<html>body</html>\r\n")
	structure := fetchBodyStructure(message)
	if !strings.Contains(structure, `"TEXT" "HTML"`) || strings.Contains(structure, `"TEXT" "PLAIN" NIL NIL NIL "7BIT" 0 0`) {
		t.Fatalf("BODYSTRUCTURE = %s; want MIME metadata despite unrelated malformed header", structure)
	}
}

func TestFetchBodyStructureIsComplete(t *testing.T) {
	message := []byte("From: sender@example.test\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nbody\r\n")
	structure := fetchBodyStructure(message)
	want := `("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 6 1 NIL NIL NIL NIL)`
	if structure != want {
		t.Fatalf("BODYSTRUCTURE = %s, want %s", structure, want)
	}
}

func TestFetchBodyStructureIncludesMultipartParts(t *testing.T) {
	message := []byte("Content-Type: multipart/alternative; boundary=part\r\n\r\n--part\r\nContent-Type: text/plain\r\n\r\nplain\r\n--part\r\nContent-Type: text/html\r\n\r\n<html>html</html>\r\n--part--\r\n")
	structure := fetchBodyStructure(message)
	if !strings.Contains(structure, `("TEXT" "PLAIN"`) || !strings.Contains(structure, `("TEXT" "HTML"`) {
		t.Fatalf("multipart BODYSTRUCTURE = %s", structure)
	}
}

func TestBodySectionDataReturnsMultipartPartBody(t *testing.T) {
	message := []byte("Content-Type: multipart/alternative; boundary=part\r\n\r\n--part\r\nContent-Type: text/plain\r\n\r\nplain\r\n--part\r\nContent-Type: text/html\r\n\r\n<html>html</html>\r\n--part--\r\n")
	if got, want := string(bodySectionData("1", message)), "plain"; got != want {
		t.Fatalf("BODY[1] = %q, want %q", got, want)
	}
}

func TestBodySectionDataReturnsPlainBodyForNumericSection(t *testing.T) {
	message := []byte("From: sender@example.test\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nplain body\r\n")
	if got, want := string(bodySectionData("1", message)), "plain body\r\n"; got != want {
		t.Fatalf("BODY[1] = %q, want %q", got, want)
	}
}

func TestFetchNumericBodySectionReturnsPlainBody(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("From: sender@example.test\r\nSubject: rendered message\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nplain body\r\n")
	if _, err := store.Deliver("alice", message); err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	state := &session{authenticated: true, selected: true, mailbox: "alice"}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	server.fetch("a001", []string{"1", "(BODY[1])"}, state, writer, false)
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}

	got := output.String()
	if !strings.Contains(got, "BODY[1] {12}\r\nplain body\r\n") {
		t.Fatalf("BODY[1] fetch response = %q; want the plain body literal", got)
	}
	if strings.Contains(got, "From: sender@example.test") || strings.Contains(got, "Subject: rendered message") {
		t.Fatalf("BODY[1] fetch response contains message headers: %q", got)
	}
}

func TestHeaderFetchSetsSeenAndKeepsRecent(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("From: sender@example.test\r\nSubject: unread test\r\n\r\nmessage body\r\n")); err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	state := &session{authenticated: true, selected: true, mailbox: "alice"}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	server.fetch("a001", []string{"1", "(UID BODY[HEADER.FIELDS (FROM SUBJECT)])"}, state, writer, true)
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "FLAGS (\\Seen \\Recent)") {
		t.Fatalf("new message fetch flags = %q; want \\Seen and \\Recent", output.String())
	}
	messages, err := store.List("alice")
	if err != nil || len(messages) != 1 || !messages[0].Flags['S'] {
		t.Fatalf("header fetch did not set Seen = %#v, error = %v", messages, err)
	}
	output.Reset()
	server.fetch("a002", []string{"1", "(UID BODY[])"}, state, writer, true)
	messages, err = store.List("alice")
	if err != nil || len(messages) != 1 || !messages[0].Flags['S'] {
		t.Fatalf("full body fetch flags = %#v, error = %v; want Seen", messages, err)
	}
	if strings.Contains(output.String(), "\\Recent") {
		t.Fatalf("seen message fetch still reported \\Recent: %q", output.String())
	}
}

func TestRecentMessageIsReportedToOnlyOneSession(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: recent test\r\n\r\nmessage\r\n")); err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store}
	first := &session{authenticated: true, selected: true, mailbox: "alice"}
	second := &session{authenticated: true, selected: true, mailbox: "alice"}
	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	server.fetch("a001", []string{"1", "(UID FLAGS)"}, first, writer, true)
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "FLAGS (\\Recent)") {
		t.Fatalf("first session flags = %q; want \\Recent", output.String())
	}

	output.Reset()
	server.fetch("a002", []string{"1", "(UID FLAGS)"}, second, writer, true)
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "\\Recent") {
		t.Fatalf("second session flags = %q; did not want \\Recent", output.String())
	}
}

func TestCopyAndUIDExpunge(t *testing.T) {
	testUser := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver(testUser, []byte("Subject: first\r\n\r\nfirst\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver(testUser, []byte("Subject: second\r\n\r\nsecond\r\n")); err != nil {
		t.Fatal(err)
	}
	messages, err := store.List(testUser)
	if err != nil {
		t.Fatal(err)
	}
	deleted := messages[0]
	deleted.Flags['D'] = true
	if _, err := store.SetFlags(testUser, deleted, deleted.Flags); err != nil {
		t.Fatal(err)
	}

	server := &Server{Store: store}
	state := &session{mailbox: testUser, selected: true}
	var responses []string
	write := func(format string, args ...any) error {
		responses = append(responses, fmt.Sprintf(format, args...))
		return nil
	}
	validity, _, err := store.UIDState(testUser)
	if err != nil {
		t.Fatal(err)
	}
	server.copy("a001", []string{"2", "INBOX"}, state, write, true)
	if len(responses) != 2 || responses[0] != "* 3 EXISTS" || !strings.Contains(responses[1], fmt.Sprintf("COPYUID %d 2 3", validity)) {
		t.Fatalf("copy responses = %#v", responses)
	}
	responses = nil
	server.expungeUID("a002", []string{"1:*"}, state, write)
	if len(responses) != 2 || responses[0] != "* 1 EXPUNGE" || responses[1] != "a002 OK UID EXPUNGE completed" {
		t.Fatalf("expunge responses = %#v", responses)
	}
	remaining, err := store.List(testUser)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 2 {
		t.Fatalf("remaining messages = %d, want 2", len(remaining))
	}
}

func TestExpungeSequenceTracksAnnouncedRemoval(t *testing.T) {
	state := &session{
		selected:      true,
		sequence:      []uint32{101, 202},
		sequenceReady: true,
		exists:        2,
	}
	removeSequenceUID(state, 101)
	var responses []string
	_, err, _ := syncSequenceAndNotify(state, nil, func(format string, args ...any) error {
		responses = append(responses, fmt.Sprintf(format, args...))
		return nil
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(responses) != 1 || responses[0] != "* 1 EXPUNGE" {
		t.Fatalf("late removal responses = %#v; want one EXPUNGE", responses)
	}
	if state.exists != 0 || len(state.sequence) != 0 {
		t.Fatalf("sequence after late removal = %#v, exists=%d", state.sequence, state.exists)
	}
}

func TestCopyToSlashQualifiedFolder(t *testing.T) {
	testUser := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	source, err := store.Deliver(testUser, []byte("Subject: source\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	sourceDate := time.Date(2026, time.October, 18, 9, 51, 0, 0, time.UTC)
	if source, err = store.SetInternalDate(testUser, source, sourceDate); err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure(testUser + "/BitcoinLayer"); err != nil {
		t.Fatal(err)
	}

	server := &Server{Store: store}
	state := &session{rootMailbox: testUser, mailbox: testUser, selected: true}
	var responses []string
	write := func(format string, args ...any) error {
		responses = append(responses, fmt.Sprintf(format, args...))
		return nil
	}
	validity, _, err := store.UIDState(testUser + "/BitcoinLayer")
	if err != nil {
		t.Fatal(err)
	}
	server.copy("a001", []string{"1", "INBOX/BitcoinLayer"}, state, write, false)
	if len(responses) != 1 || !strings.Contains(responses[0], fmt.Sprintf("COPYUID %d 1 1", validity)) {
		t.Fatalf("copy responses = %#v", responses)
	}
	messages, err := store.List(testUser + "/BitcoinLayer")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("destination messages = %d, want 1", len(messages))
	}
	if !messages[0].InternalDate.Equal(sourceDate) {
		t.Fatalf("copied INTERNALDATE = %s, want %s", messages[0].InternalDate, sourceDate)
	}
}

func TestNestedInboxFolderMailboxResolution(t *testing.T) {
	testUser := testUsername(t)
	mailbox, ok := resolveMailbox(testUser, "INBOX/Projects/2026")
	if !ok || mailbox != testUser+"/Projects.2026" {
		t.Fatalf("resolved mailbox = %q, %v; want %s/Projects.2026, true", mailbox, ok, testUser)
	}
	if _, ok := resolveMailbox(testUser, "INBOX/Projects//2026"); ok {
		t.Fatal("empty nested folder component was accepted")
	}
}

func TestListAdvertisesTopLevelFolder(t *testing.T) {
	testUser := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure(testUser + "/Cigna"); err != nil {
		t.Fatal(err)
	}

	server := &Server{Store: store}
	state := &session{rootMailbox: testUser, authenticated: true}
	var response bytes.Buffer
	writer := bufio.NewWriter(&response)
	server.listMailboxes("a001", []string{"", "*"}, state, writer, "LIST")

	if !strings.Contains(response.String(), `"Cigna"`) || strings.Contains(response.String(), `"INBOX.Cigna"`) {
		t.Fatalf("LIST response = %q, want Cigna beside INBOX", response.String())
	}
}

func TestStatusQuotesMailboxWithSpaces(t *testing.T) {
	testUser := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(username string) (string, bool) {
			return testUser, strings.EqualFold(username, testUser)
		},
		Authenticate: func(username, password string) bool {
			return username == testUser && password == "changeit"
		},
		Logger: slog.Default(),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.handle(ctx, serverConn)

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
		if _, writeErr := fmt.Fprintf(clientConn, "%s\r\n", line); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	readLine()
	writeLine(fmt.Sprintf("a001 LOGIN %s changeit", testUser))
	if result := readLine(); !strings.HasPrefix(result, "a001 OK") {
		t.Fatalf("login result = %q", result)
	}
	writeLine(`a002 CREATE "Folder With Space"`)
	if result := readLine(); result != "a002 OK CREATE completed" {
		t.Fatalf("create result = %q", result)
	}
	writeLine(`a003 STATUS "Folder With Space" (MESSAGES UNSEEN)`)
	status := readLine()
	if status != `* STATUS "Folder With Space" (MESSAGES 0 UNSEEN 0)` {
		t.Fatalf("status result = %q", status)
	}
	if result := readLine(); result != "a003 OK STATUS completed" {
		t.Fatalf("status completion = %q", result)
	}
}

func TestSelectReportsRecentMessages(t *testing.T) {
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Deliver("alice", []byte("Subject: recent\r\n\r\nmessage\r\n")); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(username string) (string, bool) {
			return "alice", strings.EqualFold(username, "alice")
		},
		Authenticate: func(username, password string) bool {
			return username == "alice" && password == "secret"
		},
		Logger: slog.Default(),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.handle(ctx, serverConn)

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
		if _, writeErr := fmt.Fprintf(clientConn, "%s\r\n", line); writeErr != nil {
			t.Fatal(writeErr)
		}
	}

	readLine()
	writeLine("a001 LOGIN alice secret")
	if result := readLine(); !strings.HasPrefix(result, "a001 OK") {
		t.Fatalf("login result = %q", result)
	}
	writeLine("a002 SELECT INBOX")
	selectLines := readIMAPTaggedReply(&imapTestSession{t: t, conn: clientConn, reader: reader}, "a002")
	if !slices.Contains(selectLines, "* 1 RECENT") {
		t.Fatalf("SELECT response = %v, want * 1 RECENT", selectLines)
	}
}

func TestCreateListAndSelectFolder(t *testing.T) {
	testUser := testUsername(t)
	store, err := maildir.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Hostname: "mail.example.test",
		Store:    store,
		Resolve: func(username string) (string, bool) {
			return testUser, strings.EqualFold(username, testUser)
		},
		Authenticate: func(username, password string) bool {
			return username == testUser && password == "changeit"
		},
		Logger: slog.Default(),
	}
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.handle(ctx, serverConn)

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
		if _, writeErr := fmt.Fprintf(clientConn, "%s\r\n", line); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	readTaggedReply := func(tag string) []string {
		var lines []string
		for {
			line := readLine()
			lines = append(lines, line)
			if strings.HasPrefix(line, tag+" ") {
				return lines
			}
		}
	}

	readLine()
	writeLine(fmt.Sprintf("a001 LOGIN %s changeit", testUser))
	if result := readLine(); !strings.HasPrefix(result, "a001 OK") {
		t.Fatalf("login result = %q", result)
	}
	writeLine("a002 CREATE Projects")
	if result := readLine(); result != "a002 OK CREATE completed" {
		t.Fatalf("create result = %q", result)
	}
	writeLine("a003 LIST \"\" \"*\"")
	listLines := []string{readLine(), readLine(), readLine()}
	if !strings.Contains(strings.Join(listLines, "\n"), `"Projects"`) || strings.Contains(strings.Join(listLines, "\n"), `"INBOX.Projects"`) {
		t.Fatalf("list result = %#v", listLines)
	}
	writeLine("a004 SELECT Projects")
	selectLines := readTaggedReply("a004")
	if result := selectLines[len(selectLines)-1]; result != "a004 OK [READ-WRITE] SELECT completed" {
		t.Fatalf("select result = %#v", selectLines)
	}
	writeLine("a005 CREATE INBOX/Projects/2026")
	if result := readLine(); result != "a005 OK CREATE completed" {
		t.Fatalf("nested create result = %q", result)
	}
	writeLine("a006 SELECT INBOX/Projects/2026")
	selectLines = readTaggedReply("a006")
	if result := selectLines[len(selectLines)-1]; result != "a006 OK [READ-WRITE] SELECT completed" {
		t.Fatalf("nested select result = %#v", selectLines)
	}
	writeLine("a007 RENAME INBOX/Projects/2026 INBOX/Archive/2026")
	if result := readLine(); result != "a007 OK RENAME completed" {
		t.Fatalf("rename result = %q", result)
	}
	writeLine("a008 SELECT INBOX/Archive/2026")
	selectLines = readTaggedReply("a008")
	if result := selectLines[len(selectLines)-1]; result != "a008 OK [READ-WRITE] SELECT completed" {
		t.Fatalf("renamed select result = %#v", selectLines)
	}
	writeLine("a009 RENAME Archive/2026 INBOX/Archive/2026")
	if result := readLine(); result != "a009 OK RENAME completed" {
		t.Fatalf("equivalent rename result = %q", result)
	}
	writeLine("a010 DELETE INBOX/Archive")
	if result := readLine(); result != "a010 OK DELETE completed" {
		t.Fatalf("delete result = %q", result)
	}
	if folders, err := store.ListMailboxes(testUser); err != nil || len(folders) != 1 || folders[0] != "Projects" {
		t.Fatalf("remaining folders after delete = %#v, error = %v", folders, err)
	}
	writeLine("a011 DELETE Projects")
	if result := readLine(); result != "a011 OK DELETE completed" {
		t.Fatalf("second delete result = %q", result)
	}
	if folders, err := store.ListMailboxes(testUser); err != nil || len(folders) != 0 {
		t.Fatalf("remaining folders after second delete = %#v, error = %v", folders, err)
	}
}
