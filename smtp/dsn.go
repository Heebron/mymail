package smtp

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"strings"
	"time"
)

func buildDSN(reportingMTA, sender string, original []byte, failures []recipientFailure, arrival time.Time) []byte {
	if reportingMTA == "" {
		reportingMTA = "localhost"
	}
	if arrival.IsZero() {
		arrival = time.Now()
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	boundary := writer.Boundary()

	humanPart, _ := writer.CreatePart(textPartHeader("text/plain; charset=utf-8"))
	fmt.Fprintf(humanPart, "This is the mail system at %s.\r\n\r\nDelivery failed for:\r\n", dsnValue(reportingMTA))
	for _, failure := range failures {
		fmt.Fprintf(humanPart, "  %s: %s %s\r\n", dsnValue(failure.Recipient), dsnValue(failure.Status), dsnValue(failure.Text))
	}

	statusPart, _ := writer.CreatePart(textPartHeader("message/delivery-status"))
	fmt.Fprintf(statusPart, "Reporting-MTA: dns; %s\r\nArrival-Date: %s\r\n", dsnValue(reportingMTA), arrival.Format(time.RFC1123Z))
	for _, failure := range failures {
		status := failure.Status
		if status == "" {
			if failure.Permanent {
				status = "5.4.0"
			} else {
				status = "4.4.0"
			}
		}
		diagnostic := strings.TrimSpace(fmt.Sprintf("%d %s %s", failure.Code, status, failure.Text))
		fmt.Fprintf(statusPart, "\r\nFinal-Recipient: rfc822; %s\r\nAction: failed\r\nStatus: %s\r\nDiagnostic-Code: smtp; %s\r\n", dsnValue(failure.Recipient), dsnValue(status), dsnValue(diagnostic))
	}

	originalPart, _ := writer.CreatePart(textPartHeader("text/rfc822-headers"))
	originalPart.Write(originalHeaders(original))
	_ = writer.Close()

	var message bytes.Buffer
	fmt.Fprintf(&message, "From: MAILER-DAEMON@%s\r\nTo: %s\r\nDate: %s\r\nSubject: Delivery Status Notification (Failure)\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"%s\"\r\n\r\n", dsnValue(reportingMTA), dsnValue(sender), arrival.Format(time.RFC1123Z), boundary)
	message.Write(body.Bytes())
	return message.Bytes()
}

func textPartHeader(contentType string) textproto.MIMEHeader {
	header := make(textproto.MIMEHeader)
	header.Set("Content-Type", contentType)
	return header
}

func originalHeaders(message []byte) []byte {
	if index := bytes.Index(message, []byte("\r\n\r\n")); index >= 0 {
		return message[:index+2]
	}
	if index := bytes.Index(message, []byte("\n\n")); index >= 0 {
		return message[:index+1]
	}
	return message
}

func dsnValue(value string) string {
	value = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value)
	return strings.TrimSpace(value)
}
