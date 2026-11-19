package plugins

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"mime/quotedprintable"
	"strings"
	"testing"
	"time"
)

var lotterySubject = "Lottery winner \u20ac"

// trainingMbox is an mbox file (RFC 4155, LF line endings) holding three spam
// messages. The first body contains an mboxrd-quoted ">From " line and an
// unquoted "From " line that must not start a new message. The third message
// is a SpamAssassin report wrapper whose original must be trained.
var trainingMbox = "From spammer1@example.com Mon Nov 16 10:00:00 2026\n" +
	"Return-Path: <spammer1@example.com>\n" +
	"From: Spammer One <spammer1@example.com>\n" +
	"To: ken@thepratts.us\n" +
	"Subject: Cheap meds\n" +
	"Message-ID: <one@spam.example>\n" +
	"\n" +
	"buy now\n" +
	">From the pharmacy, with love\n" +
	"\n" +
	"From the desk of the CEO\n" +
	"act fast\n" +
	"\n" +
	"From spammer2@example.com Mon Nov 16 10:05:00 2026\n" +
	"From: spammer2@example.com\n" +
	"To: ken@thepratts.us\n" +
	"Subject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(lotterySubject)) + "?=\n" +
	"\n" +
	"claim prize\n" +
	"\n" +
	"From - Mon Nov 16 10:10:00 2026\n" +
	strings.ReplaceAll(spamAssassinReport("message/rfc822"), "\r\n", "\n") +
	"\n"

var trainingMboxMessages = []string{
	"Return-Path: <spammer1@example.com>\n" +
		"From: Spammer One <spammer1@example.com>\n" +
		"To: ken@thepratts.us\n" +
		"Subject: Cheap meds\n" +
		"Message-ID: <one@spam.example>\n" +
		"\n" +
		"buy now\n" +
		"From the pharmacy, with love\n" +
		"\n" +
		"From the desk of the CEO\n" +
		"act fast\n",
	"From: spammer2@example.com\n" +
		"To: ken@thepratts.us\n" +
		"Subject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(lotterySubject)) + "?=\n" +
		"\n" +
		"claim prize\n",
	trainingOriginalMessage,
}

func wrapBase64(data string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(data))
	var lines []string
	for len(encoded) > 76 {
		lines = append(lines, encoded[:76])
		encoded = encoded[76:]
	}
	lines = append(lines, encoded)
	return strings.Join(lines, "\r\n")
}

func encodeQuotedPrintable(t *testing.T, data string) string {
	t.Helper()
	var buf bytes.Buffer
	writer := quotedprintable.NewWriter(&buf)
	if _, err := writer.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestExtractForwardedEmailsSplitsMboxAttachment(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{
			name: "application/mbox attachment",
			data: trainingForward("spam-ken@thepratts.us", "Content-Type: application/mbox; name=\"spam.mbox\"\r\nContent-Disposition: attachment; filename=\"spam.mbox\"\r\n", trainingMbox),
		},
		{
			name: "base64 octet-stream attachment without extension",
			data: trainingForward("spam-ken@thepratts.us", "Content-Type: application/octet-stream; name=\"Junk\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"Junk\"\r\n", wrapBase64(trainingMbox)),
		},
		{
			name: "quoted-printable text/plain .mbx attachment",
			data: trainingForward("spam-ken@thepratts.us", "Content-Type: text/plain; charset=UTF-8; name=\"spam.mbx\"\r\nContent-Transfer-Encoding: quoted-printable\r\nContent-Disposition: attachment; filename=\"spam.mbx\"\r\n", encodeQuotedPrintable(t, trainingMbox)),
		},
		{
			name: "application/mbox message body",
			data: "From: Ken <ken@thepratts.us>\r\nTo: spam-ken@thepratts.us\r\nSubject: spam\r\nMIME-Version: 1.0\r\nContent-Type: application/mbox\r\n\r\n" + trainingMbox,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emails := extractForwardedEmails([]byte(tt.data))
			if len(emails) != len(trainingMboxMessages) {
				t.Fatalf("extracted %d emails, want %d: %q", len(emails), len(trainingMboxMessages), emails)
			}
			for i, want := range trainingMboxMessages {
				if got := normalizeTrainingMessage(string(emails[i])); got != normalizeTrainingMessage(want) {
					t.Errorf("email %d = %q, want %q", i+1, got, normalizeTrainingMessage(want))
				}
			}
		})
	}
}

func TestExtractForwardedEmailsIgnoresNonMboxAttachment(t *testing.T) {
	notes := "From the desk of the CEO\nplease review\n"
	data := trainingForward("spam-ken@thepratts.us", "Content-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\n", notes)
	emails := extractForwardedEmails([]byte(data))
	if len(emails) != 1 || string(emails[0]) != data {
		t.Fatalf("extracted %q, want the whole message unchanged", emails)
	}
}

func TestSplitMboxRejectsNonMbox(t *testing.T) {
	for _, data := range []string{
		"",
		"From the desk of the CEO\nplease review\n",
		"Received: from mx.example\nSubject: hello\n\nFrom me\n",
	} {
		if messages := splitMbox([]byte(data)); len(messages) != 0 {
			t.Errorf("splitMbox(%q) = %q, want no messages", data, messages)
		}
	}
}

func TestSpamdTrainingTrainsEachMboxMessage(t *testing.T) {
	recipient := "spam-ken@thepratts.us"
	address, requests := startFakeSpamdTell(t)
	client := NewSpamdClient()
	if err := client.Initialize(context.Background(), slog.Default(), map[string]any{"address": address, "timeout": "5s"}); err != nil {
		t.Fatal(err)
	}
	message := &Message{
		Data:       []byte(trainingForward(recipient, "Content-Type: application/mbox; name=\"spam.mbox\"\r\nContent-Disposition: attachment; filename=\"spam.mbox\"\r\n", trainingMbox)),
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
	for i, want := range trainingMboxMessages {
		select {
		case request := <-requests:
			if request.err != nil {
				t.Fatal(request.err)
			}
			if request.class != "spam" {
				t.Fatalf("message %d Message-class = %q, want spam", i+1, request.class)
			}
			if got := normalizeTrainingMessage(request.body); got != normalizeTrainingMessage(want) {
				t.Fatalf("message %d trained on %q, want %q", i+1, got, normalizeTrainingMessage(want))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("spamd received %d TELL requests, want %d", i, len(trainingMboxMessages))
		}
	}
	report := string(message.Data)
	for _, want := range []string{
		"Trained message count: 3",
		"Subject: Cheap meds",
		"Subject: " + lotterySubject,
		"Subject: Casino",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("training report missing %q:\n%s", want, report)
		}
	}
}
