package plugins

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

const dmarcTestFilename = "comcast.net!thepratts.us!1795219200!1795305599.xml.gz"
const dmarcTestReportID = "report-id-test-123"

func TestDMARCMultipartWithNonIdentityEncoding(t *testing.T) {
	for _, lineEnding := range []string{"\r\n", "\n"} {
		t.Run(fmt.Sprintf("line ending %q", lineEnding), func(t *testing.T) {
			xmlData, compressed := dmarcTestGzipReport(t)
			message := &Message{Data: dmarcTestMultipartMessage("multipart/mixed", "_=_swift_v4_test_=_", "quoted-printable", lineEnding, dmarcTestParts(compressed, lineEnding), true)}
			result := dmarcTestProcess(t, message)
			if !result.StopChain {
				t.Fatal("DMARC report was not summarized")
			}

			top, parts := dmarcTestTopParts(t, message.Data)
			if got := top.Header.Get(dmarcReportMarkerHeader); got == "" {
				t.Fatal("summary marker header is missing")
			}
			if got := top.Header.Get("Content-Transfer-Encoding"); got != "" {
				t.Fatalf("top-level multipart transfer encoding = %q, want removed", got)
			}
			gotGzip, html := dmarcTestFindReportParts(t, parts)
			if !bytes.Equal(gotGzip, compressed) {
				t.Fatal("rewritten message did not preserve the original gzip attachment")
			}
			if got := dmarcTestGunzip(t, gotGzip); !bytes.Equal(got, xmlData) {
				t.Fatal("original gzip attachment no longer decodes to the original XML")
			}
			if !bytes.Contains(html, []byte("Comcast")) || !bytes.Contains(html, []byte(dmarcTestReportID)) {
				t.Fatalf("summary HTML is missing report details: %s", html)
			}
		})
	}
}

func TestDMARCMultipartReportWithNonIdentityEncodingIsWrappedCleanly(t *testing.T) {
	_, compressed := dmarcTestGzipReport(t)
	lineEnding := "\r\n"
	message := &Message{Data: dmarcTestMultipartMessage("multipart/report; report-type=feedback", "report-boundary", "quoted-printable", lineEnding, dmarcTestParts(compressed, lineEnding), false)}
	result := dmarcTestProcess(t, message)
	if !result.StopChain {
		t.Fatal("DMARC report was not summarized")
	}
	top, parts := dmarcTestTopParts(t, message.Data)
	if got := top.Header.Get("Content-Transfer-Encoding"); got != "" {
		t.Fatalf("top-level transfer encoding = %q, want removed", got)
	}
	if len(parts) < 2 {
		t.Fatalf("wrapped message has %d parts, want original and summary parts", len(parts))
	}
	if got := parts[0].header.Get("Content-Transfer-Encoding"); got != "" {
		t.Fatalf("wrapped original multipart retains invalid transfer encoding %q", got)
	}
	_, nestedParams, err := mime.ParseMediaType(parts[0].header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	nestedParts := dmarcTestReadParts(t, bytes.NewReader(parts[0].body), nestedParams["boundary"])
	gotGzip, _ := dmarcTestFindReportParts(t, nestedParts)
	if !bytes.Equal(gotGzip, compressed) {
		t.Fatal("wrapped original report did not preserve the gzip attachment")
	}
}

func TestDMARCMultipartWithEightBitBodyUsesEightBitEncoding(t *testing.T) {
	_, compressed := dmarcTestGzipReport(t)
	lineEnding := "\r\n"
	parts := dmarcTestParts(compressed, lineEnding)
	parts[0] = strings.Replace(parts[0], "Report attached", "Résumé attached", 1)
	message := &Message{Data: dmarcTestMultipartMessage("multipart/mixed", "eight-bit-boundary", "quoted-printable", lineEnding, parts, false)}
	result := dmarcTestProcess(t, message)
	if !result.StopChain {
		t.Fatal("DMARC report was not summarized")
	}
	top, _ := dmarcTestTopParts(t, message.Data)
	if got := top.Header.Get("Content-Transfer-Encoding"); !strings.EqualFold(got, "8bit") {
		t.Fatalf("top-level transfer encoding = %q, want 8bit", got)
	}
}

func TestDMARCNestedMultipartWithNonIdentityEncodingIsScannedAsIs(t *testing.T) {
	_, compressed := dmarcTestGzipReport(t)
	lineEnding := "\r\n"
	innerBody := dmarcTestMultipartBody("inner=boundary", dmarcTestParts(compressed, lineEnding), lineEnding)
	outerParts := []string{
		"Content-Type: multipart/mixed; boundary=\"inner=boundary\"" + lineEnding +
			"Content-Transfer-Encoding: quoted-printable" + lineEnding + lineEnding + innerBody,
	}
	message := &Message{Data: dmarcTestMultipartMessage("multipart/mixed", "outer-boundary", "7bit", lineEnding, outerParts, false)}
	result := dmarcTestProcess(t, message)
	if !result.StopChain {
		t.Fatal("DMARC report in nested multipart was not summarized")
	}
	if !bytes.Contains(message.Data, []byte("Content-Transfer-Encoding: quoted-printable")) {
		t.Fatal("rewrite unexpectedly changed the nested multipart transfer-encoding header")
	}
}

func TestDMARCWellFormedSevenBitMultipartStillAppends(t *testing.T) {
	_, compressed := dmarcTestGzipReport(t)
	lineEnding := "\r\n"
	message := &Message{Data: dmarcTestMultipartMessage("multipart/mixed", "valid-boundary", "7bit", lineEnding, dmarcTestParts(compressed, lineEnding), false)}
	result := dmarcTestProcess(t, message)
	if !result.StopChain {
		t.Fatal("valid DMARC multipart was not summarized")
	}
	top, parts := dmarcTestTopParts(t, message.Data)
	if got := top.Header.Get("Content-Transfer-Encoding"); !strings.EqualFold(got, "7bit") {
		t.Fatalf("top-level transfer encoding = %q, want original 7bit", got)
	}
	if len(parts) != 3 {
		t.Fatalf("multipart has %d parts, want original two plus summary", len(parts))
	}
}

func TestDMARCSinglePartBase64ReportStillWrapsEncodedPart(t *testing.T) {
	_, compressed := dmarcTestGzipReport(t)
	lineEnding := "\r\n"
	encoded := dmarcTestBase64Lines(compressed, lineEnding)
	var input strings.Builder
	input.WriteString("From: reports@comcast.net" + lineEnding)
	input.WriteString("To: ken@thepratts.us" + lineEnding)
	input.WriteString("MIME-Version: 1.0" + lineEnding)
	input.WriteString("Content-Type: application/gzip; name=\"" + dmarcTestFilename + "\"" + lineEnding)
	input.WriteString("Content-Disposition: attachment; filename=\"" + dmarcTestFilename + "\"" + lineEnding)
	input.WriteString("Content-Transfer-Encoding: base64" + lineEnding + lineEnding)
	input.WriteString(encoded)
	message := &Message{Data: []byte(input.String())}
	result := dmarcTestProcess(t, message)
	if !result.StopChain {
		t.Fatal("single-part DMARC report was not summarized")
	}
	_, parts := dmarcTestTopParts(t, message.Data)
	if len(parts) < 2 {
		t.Fatalf("wrapped message has %d parts, want encoded report and summary", len(parts))
	}
	if got := parts[0].header.Get("Content-Transfer-Encoding"); !strings.EqualFold(got, "base64") {
		t.Fatalf("wrapped report transfer encoding = %q, want base64", got)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(parts[0].body)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, compressed) {
		t.Fatal("wrapped base64 report changed")
	}
}

type dmarcTestPart struct {
	header mail.Header
	body   []byte
}

func dmarcTestProcess(t *testing.T, message *Message) Result {
	t.Helper()
	processor := NewDMARCReportProcessor()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := processor.Initialize(context.Background(), logger, nil); err != nil {
		t.Fatal(err)
	}
	result, err := processor.Process(context.Background(), message)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func dmarcTestGzipReport(t *testing.T) ([]byte, []byte) {
	t.Helper()
	const report = `<?xml version="1.0"?>
<feedback><report_metadata><org_name>Comcast</org_name><email>dmarc@comcast.net</email><report_id>` + dmarcTestReportID + `</report_id><date_range><begin>1795219200</begin><end>1795305599</end></date_range></report_metadata><policy_published><domain>thepratts.us</domain><adkim>r</adkim><aspf>r</aspf><p>none</p></policy_published><record><row><source_ip>192.0.2.1</source_ip><count>1</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>thepratts.us</header_from></identifiers><auth_results><dkim><domain>thepratts.us</domain><selector>default</selector><result>pass</result></dkim></auth_results></record></feedback>`
	for padding := 0; padding < 10; padding++ {
		xmlData := []byte(report + strings.Repeat(" ", padding))
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		if _, err := writer.Write(xmlData); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if compressed.Len()%3 != 0 {
			return xmlData, compressed.Bytes()
		}
	}
	t.Fatal("could not produce gzip data requiring base64 padding")
	return nil, nil
}

func dmarcTestMultipartMessage(mediaType, boundary, transferEncoding, lineEnding string, parts []string, foldTransferEncoding bool) []byte {
	var message strings.Builder
	message.WriteString("From: reports@comcast.net" + lineEnding)
	message.WriteString("To: ken@thepratts.us" + lineEnding)
	message.WriteString("MIME-Version: 1.0" + lineEnding)
	message.WriteString("Content-Type: " + mediaType + "; boundary=\"" + boundary + "\"" + lineEnding)
	if foldTransferEncoding {
		message.WriteString("Content-Transfer-Encoding:" + lineEnding + " " + transferEncoding + lineEnding)
	} else {
		message.WriteString("Content-Transfer-Encoding: " + transferEncoding + lineEnding)
	}
	message.WriteString(lineEnding)
	message.WriteString(dmarcTestMultipartBody(boundary, parts, lineEnding))
	return []byte(message.String())
}

func dmarcTestMultipartBody(boundary string, parts []string, lineEnding string) string {
	var body strings.Builder
	for _, part := range parts {
		body.WriteString("--" + boundary + lineEnding)
		body.WriteString(part)
		if !strings.HasSuffix(part, lineEnding) {
			body.WriteString(lineEnding)
		}
	}
	body.WriteString("--" + boundary + "--" + lineEnding)
	return body.String()
}

func dmarcTestParts(compressed []byte, lineEnding string) []string {
	return []string{
		"Content-Type: text/plain" + lineEnding + lineEnding + "Report attached.",
		"Content-Type: application/gzip; name=\"" + dmarcTestFilename + "\"" + lineEnding +
			"Content-Disposition: attachment; filename=\"" + dmarcTestFilename + "\"" + lineEnding +
			"Content-Transfer-Encoding: base64" + lineEnding + lineEnding + dmarcTestBase64Lines(compressed, lineEnding),
	}
}

func dmarcTestBase64Lines(data []byte, lineEnding string) string {
	encoded := base64.StdEncoding.EncodeToString(data)
	var lines strings.Builder
	for len(encoded) > 76 {
		lines.WriteString(encoded[:76] + lineEnding)
		encoded = encoded[76:]
	}
	lines.WriteString(encoded + lineEnding)
	return lines.String()
}

func dmarcTestTopParts(t *testing.T, data []byte) (*mail.Message, []dmarcTestPart) {
	t.Helper()
	parsed, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(mediaType, "multipart/") {
		t.Fatalf("top-level media type is %q, want multipart", mediaType)
	}
	return parsed, dmarcTestReadParts(t, parsed.Body, params["boundary"])
}

func dmarcTestReadParts(t *testing.T, body io.Reader, boundary string) []dmarcTestPart {
	t.Helper()
	reader := multipart.NewReader(body, boundary)
	var parts []dmarcTestPart
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return parts
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, dmarcTestPart{header: mail.Header(part.Header), body: data})
	}
}

func dmarcTestFindReportParts(t *testing.T, parts []dmarcTestPart) ([]byte, []byte) {
	t.Helper()
	var compressed, html []byte
	for _, part := range parts {
		_, dispositionParams, _ := mime.ParseMediaType(part.header.Get("Content-Disposition"))
		filename := dispositionParams["filename"]
		if filename == "" {
			_, typeParams, _ := mime.ParseMediaType(part.header.Get("Content-Type"))
			filename = typeParams["name"]
		}
		if filename == dmarcTestFilename {
			decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(part.body)))
			if err != nil {
				t.Fatal(err)
			}
			compressed = decoded
		}
		if strings.HasPrefix(strings.ToLower(part.header.Get("Content-Type")), "text/html") {
			decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(part.body)))
			if err != nil {
				t.Fatal(err)
			}
			html = decoded
		}
	}
	if compressed == nil {
		t.Fatal("report gzip part not found")
	}
	return compressed, html
}

func dmarcTestGunzip(t *testing.T, compressed []byte) []byte {
	t.Helper()
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
