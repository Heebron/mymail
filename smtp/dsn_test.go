package smtp

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestBuildDSNProducesMultipartReport(t *testing.T) {
	original := []byte("From: sender@example.test\r\nSubject: original message\r\n\r\noriginal body\r\n")
	failures := []recipientFailure{
		{Recipient: "failed@example.test", Code: 550, Status: "5.1.1", Text: "user unknown", Permanent: true},
		{Recipient: "temporary@example.test", Code: 451, Status: "4.4.0", Text: "connection timed out"},
	}
	arrival := time.Date(2026, time.December, 12, 10, 7, 0, 0, time.UTC)
	data := buildDSN("mail.example.test", "sender@example.test", original, failures, arrival)
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if got := message.Header.Get("To"); got != "sender@example.test" {
		t.Fatalf("DSN To = %q", got)
	}
	mediaType, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	if mediaType != "multipart/report" || params["report-type"] != "delivery-status" {
		t.Fatalf("DSN Content-Type = %q; report-type=%q", mediaType, params["report-type"])
	}
	reader := multipart.NewReader(message.Body, params["boundary"])
	var parts [][]byte
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		partData, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, append([]byte(part.Header.Get("Content-Type")+"\n"), partData...))
	}
	if len(parts) != 3 {
		t.Fatalf("multipart report has %d parts, want 3", len(parts))
	}
	for _, expected := range []string{
		"text/plain; charset=utf-8",
		"message/delivery-status",
		"Final-Recipient: rfc822; failed@example.test",
		"Action: failed",
		"Status: 5.1.1",
		"Diagnostic-Code: smtp; 550 5.1.1 user unknown",
		"Final-Recipient: rfc822; temporary@example.test",
		"Status: 4.4.0",
		"text/rfc822-headers",
		"Subject: original message",
	} {
		joined := string(bytes.Join(parts, []byte("\n")))
		if !strings.Contains(joined, expected) {
			t.Fatalf("DSN report missing %q: %s", expected, joined)
		}
	}
	if bytes.Contains(parts[2], []byte("original body")) {
		t.Fatalf("original body included in headers-only DSN part: %q", parts[2])
	}
}

func TestIsPermanentSMTPAndSplitFailures(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "smtp permanent", err: smtpResponseError{Code: 550, Text: "5.1.1 user unknown"}, want: true},
		{name: "wrapped smtp permanent", err: errors.New("forward message: SMTP 554 5.6.3 unsupported data"), want: true},
		{name: "temporary smtp", err: smtpResponseError{Code: 451, Text: "4.4.0 timeout"}},
		{name: "temporary network error", err: errors.New("connection timed out")},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isPermanent(test.err); got != test.want {
				t.Fatalf("isPermanent(%v) = %t, want %t", test.err, got, test.want)
			}
		})
	}
}
