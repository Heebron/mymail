package plugins

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
)

const trainingOriginalMessage = "Received: from mx.spammer.example (mx.spammer.example [192.0.2.10])\r\n" +
	"From: Spammer <spammer@example.com>\r\n" +
	"To: ken@thepratts.us\r\n" +
	"Subject: Casino\r\n" +
	"Message-ID: <original@spammer.example>\r\n" +
	"\r\n" +
	"win cash\r\n"

const spamAssassinReportBoundary = "----------=_6553A0B1.1F2E3D4C"

// spamAssassinReport builds a report_safe wrapper the way SpamAssassin does:
// a multipart/mixed report with the untouched original attached. originalType
// is message/rfc822 for report_safe 1 and text/plain for report_safe 2.
func spamAssassinReport(originalType string) string {
	return "From: Spammer <spammer@example.com>\r\n" +
		"To: ken@thepratts.us\r\n" +
		"Subject: *****SPAM***** Casino\r\n" +
		"X-Spam-Flag: YES\r\n" +
		"X-Spam-Status: Yes, score=12.3 required=5.0\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"" + spamAssassinReportBoundary + "\"\r\n" +
		"\r\n" +
		"This is a multi-part message in MIME format.\r\n" +
		"\r\n" +
		"--" + spamAssassinReportBoundary + "\r\n" +
		"Content-Type: text/plain; charset=iso-8859-1\r\n" +
		"Content-Disposition: inline\r\n" +
		"Content-Transfer-Encoding: 8bit\r\n" +
		"\r\n" +
		"Spam detection software, running on the system \"texas\", has\r\n" +
		"identified this incoming email as possible spam.\r\n" +
		"\r\n" +
		"--" + spamAssassinReportBoundary + "\r\n" +
		"Content-Type: " + originalType + "; x-spam-type=original\r\n" +
		"Content-Description: original message before SpamAssassin\r\n" +
		"Content-Disposition: inline\r\n" +
		"Content-Transfer-Encoding: 8bit\r\n" +
		"\r\n" +
		trainingOriginalMessage +
		"\r\n" +
		"--" + spamAssassinReportBoundary + "--\r\n"
}

func trainingForward(recipient, attachmentHeaders, attachment string) string {
	return "From: Ken <ken@thepratts.us>\r\n" +
		"To: " + recipient + "\r\n" +
		"Subject: Fwd: *****SPAM***** Casino\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"------------outer\"\r\n" +
		"\r\n" +
		"This is a multi-part message in MIME format.\r\n" +
		"--------------outer\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: 7bit\r\n" +
		"\r\n" +
		"This one is not spam.\r\n" +
		"\r\n" +
		"--------------outer\r\n" +
		attachmentHeaders +
		"\r\n" +
		attachment +
		"\r\n" +
		"--------------outer--\r\n"
}

func TestExtractForwardedEmailsReturnsOnlyOriginalMessage(t *testing.T) {
	report := spamAssassinReport("message/rfc822")
	nestedReport := strings.Replace(
		spamAssassinReport("message/rfc822"),
		trainingOriginalMessage,
		strings.Replace(spamAssassinReport("message/rfc822"), spamAssassinReportBoundary, "----------=_INNER", -1),
		1,
	)
	tests := []struct {
		name string
		data string
	}{
		{
			name: "SpamAssassin report forwarded as attachment",
			data: trainingForward("ham-ken@thepratts.us", "Content-Type: message/rfc822; name=\"Casino.eml\"\r\nContent-Disposition: attachment; filename=\"Casino.eml\"\r\n", report),
		},
		{
			name: "base64 encoded SpamAssassin report forwarded as attachment",
			data: trainingForward("ham-ken@thepratts.us", "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"Casino.eml\"\r\n", base64.StdEncoding.EncodeToString([]byte(report))),
		},
		{
			name: "report_safe 2 SpamAssassin report forwarded as attachment",
			data: trainingForward("ham-ken@thepratts.us", "Content-Type: message/rfc822\r\n", spamAssassinReport("text/plain")),
		},
		{
			name: "nested SpamAssassin reports forwarded as attachment",
			data: trainingForward("ham-ken@thepratts.us", "Content-Type: message/rfc822\r\n", nestedReport),
		},
		{
			name: "SpamAssassin report redirected",
			data: "Resent-To: ham-ken@thepratts.us\r\n" + report,
		},
		{
			name: "report_safe 2 SpamAssassin report redirected",
			data: "Resent-To: ham-ken@thepratts.us\r\n" + spamAssassinReport("text/plain"),
		},
		{
			name: "forwarded inline with original attached",
			data: trainingForward("ham-ken@thepratts.us", "Content-Type: message/rfc822; x-spam-type=original\r\nContent-Description: original message before SpamAssassin\r\n", trainingOriginalMessage),
		},
		{
			name: "SpamAssassin report as message/rfc822 body",
			data: "From: Ken <ken@thepratts.us>\r\nTo: spam-ken@thepratts.us\r\nContent-Type: message/rfc822\r\n\r\n" + report,
		},
		{
			name: "plain message forwarded as attachment",
			data: trainingForward("spam-ken@thepratts.us", "Content-Type: message/rfc822\r\n", trainingOriginalMessage),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emails := extractForwardedEmails([]byte(tt.data))
			if len(emails) != 1 {
				t.Fatalf("extracted %d emails, want 1: %q", len(emails), emails)
			}
			if got, want := normalizeTrainingMessage(string(emails[0])), normalizeTrainingMessage(trainingOriginalMessage); got != want {
				t.Fatalf("extracted email = %q, want original %q", got, want)
			}
		})
	}
}

func TestSpamdTrainingSendsOnlyOriginalMessage(t *testing.T) {
	for _, class := range []string{"ham", "spam"} {
		t.Run(class, func(t *testing.T) {
			recipient := class + "-ken@thepratts.us"
			address, requests := startFakeSpamdTell(t)
			client := NewSpamdClient()
			if err := client.Initialize(context.Background(), slog.Default(), map[string]any{"address": address}); err != nil {
				t.Fatal(err)
			}
			message := &Message{
				Data:       []byte(trainingForward(recipient, "Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"Casino.eml\"\r\n", spamAssassinReport("message/rfc822"))),
				From:       "ken@thepratts.us",
				Recipients: []string{recipient},
				Recipient:  recipient,
				Mailbox:    "ken",
			}
			result, err := client.Process(context.Background(), message)
			if err != nil {
				t.Fatalf("Process() error = %v", err)
			}
			if result.Decision != Accept {
				t.Fatalf("Process() decision = %s, want accept", result.Decision)
			}
			request := <-requests
			if request.err != nil {
				t.Fatal(request.err)
			}
			if request.class != class {
				t.Fatalf("Message-class = %q, want %q", request.class, class)
			}
			if got, want := normalizeTrainingMessage(request.body), normalizeTrainingMessage(trainingOriginalMessage); got != want {
				t.Fatalf("spamd trained on %q, want only original %q", got, want)
			}
			if !strings.Contains(string(message.Data), "SpamAssassin training output: "+strings.ToUpper(class)) {
				t.Fatalf("training report missing class: %s", message.Data)
			}
		})
	}
}

type fakeSpamdTellRequest struct {
	class string
	body  string
	err   error
}

func startFakeSpamdTell(t *testing.T) (string, <-chan fakeSpamdTellRequest) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := make(chan fakeSpamdTellRequest, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				requestLine, err := reader.ReadString('\n')
				if err != nil {
					requests <- fakeSpamdTellRequest{err: err}
					return
				}
				if got := strings.TrimSpace(requestLine); got != "TELL SPAMC/1.5" {
					requests <- fakeSpamdTellRequest{err: fmt.Errorf("request line = %q, want TELL SPAMC/1.5", got)}
					return
				}
				headers := make(map[string]string)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						requests <- fakeSpamdTellRequest{err: err}
						return
					}
					line = strings.TrimRight(line, "\r\n")
					if line == "" {
						break
					}
					name, value, _ := strings.Cut(line, ":")
					headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
				}
				length, err := strconv.Atoi(headers["content-length"])
				if err != nil {
					requests <- fakeSpamdTellRequest{err: fmt.Errorf("invalid Content-length %q", headers["content-length"])}
					return
				}
				body := make([]byte, length)
				if _, err := io.ReadFull(reader, body); err != nil {
					requests <- fakeSpamdTellRequest{err: err}
					return
				}
				_, err = io.WriteString(conn, "SPAMD/1.1 0 EX_OK\r\nDidSet: local\r\n\r\n")
				requests <- fakeSpamdTellRequest{class: headers["message-class"], body: string(body), err: err}
			}(conn)
		}
	}()
	return listener.Addr().String(), requests
}

func normalizeTrainingMessage(message string) string {
	return strings.TrimRight(strings.ReplaceAll(message, "\r\n", "\n"), "\n")
}
