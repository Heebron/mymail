package smtp

import (
	"bytes"
	"strings"
	"time"
)

func receivedHeader(hostname, remoteAddr, heloName string, esmtp, tlsActive, authenticated bool) []byte {
	if hostname == "" {
		hostname = "localhost"
	}
	if heloName == "" {
		heloName = "unknown"
	}
	if remoteAddr == "" {
		remoteAddr = "unknown"
	}
	protocol := "SMTP"
	if esmtp {
		protocol = "ESMTP"
	}
	if tlsActive {
		protocol += "S"
	}
	if authenticated {
		protocol += "A"
	}
	line := "Received: from " + traceValue(heloName) + " (" + traceValue(remoteAddr) + ") by " + traceValue(hostname) + " with " + protocol + "; " + time.Now().Format(time.RFC1123Z) + "\r\n"
	return []byte(line)
}

func countReceived(data []byte) int {
	headerEnd := len(data)
	if separator := bytes.Index(data, []byte("\r\n\r\n")); separator >= 0 {
		headerEnd = separator
	} else if separator := bytes.Index(data, []byte("\n\n")); separator >= 0 {
		headerEnd = separator
	}

	count := 0
	for start := 0; start < headerEnd; {
		end := bytes.IndexByte(data[start:headerEnd], '\n')
		if end < 0 {
			end = headerEnd
		} else {
			end += start
		}
		line := bytes.TrimSuffix(data[start:end], []byte("\r"))
		if colon := bytes.IndexByte(line, ':'); colon > 0 && bytes.EqualFold(bytes.TrimSpace(line[:colon]), []byte("Received")) {
			count++
		}
		if end == headerEnd {
			break
		}
		start = end + 1
	}
	return count
}

func withReturnPath(from string, data []byte) []byte {
	path := "<>"
	if from != "" {
		from = strings.Map(func(r rune) rune {
			if r == '<' || r == '>' || r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, from)
		path = "<" + from + ">"
	}

	separator := []byte("\r\n\r\n")
	lineEnding := []byte("\r\n")
	separatorIndex := bytes.Index(data, separator)
	if separatorIndex < 0 {
		separator = []byte("\n\n")
		lineEnding = []byte("\n")
		separatorIndex = bytes.Index(data, separator)
	}
	if separatorIndex < 0 {
		result := append([]byte("Return-Path: "+path+"\r\n"), data...)
		return append(result, []byte("\r\n\r\n")...)
	}

	lines := bytes.Split(data[:separatorIndex], lineEnding)
	kept := make([][]byte, 0, len(lines))
	skipContinuation := false
	for _, line := range lines {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			if !skipContinuation {
				kept = append(kept, line)
			}
			continue
		}
		skipContinuation = false
		if colon := bytes.IndexByte(line, ':'); colon > 0 && bytes.EqualFold(bytes.TrimSpace(line[:colon]), []byte("Return-Path")) {
			skipContinuation = true
			continue
		}
		kept = append(kept, line)
	}

	result := make([]byte, 0, len(data)+len(path)+16)
	result = append(result, "Return-Path: "+path...)
	result = append(result, lineEnding...)
	result = append(result, bytes.Join(kept, lineEnding)...)
	separatorStart := separatorIndex
	if len(kept) == 0 {
		separatorStart += len(lineEnding)
	}
	result = append(result, data[separatorStart:]...)
	return result
}

func traceValue(value string) string {
	value = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	if value == "" {
		return "unknown"
	}
	return value
}
