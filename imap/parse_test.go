package imap

import (
	"bufio"
	"strings"
	"testing"
)

func TestReadCommandParsesQuotedEscapesAndLists(t *testing.T) {
	reader := bufio.NewReader(strings.NewReader(`a001 LOGIN user "a\"b\\c"` + "\r\n"))
	tag, name, args, err := readCommand(reader, func(string, ...any) error { return nil }, commandLimits{lineBytes: 1024, literalBytes: 1024, appendLiteralBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if tag != "a001" || name != "LOGIN" || len(args) != 2 || args[1].kind != quotedTok || args[1].value != `a"b\c` {
		t.Fatalf("readCommand() = %q %q %#v", tag, name, args)
	}

	reader = bufio.NewReader(strings.NewReader("a002 FETCH 1 BODY[HEADER.FIELDS (DATE SUBJECT)]<0.10> (FLAGS (\\Seen \\Flagged))\r\n"))
	tag, name, args, err = readCommand(reader, func(string, ...any) error { return nil }, commandLimits{lineBytes: 1024, literalBytes: 1024, appendLiteralBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if tag != "a002" || name != "FETCH" {
		t.Fatalf("command = %q %q", tag, name)
	}
	want := []string{"1", "BODY[HEADER.FIELDS (DATE SUBJECT)]<0.10>", "(", "FLAGS", "(", `\Seen`, `\Flagged`, ")", ")"}
	if got := tokensToStrings(args); !equalStrings(got, want) {
		t.Fatalf("FETCH tokens = %#v, want %#v", got, want)
	}
}

func TestReadCommandReadsSynchronizingAndNonSynchronizingLiterals(t *testing.T) {
	for _, test := range []struct {
		name         string
		marker       string
		continuation bool
	}{
		{name: "synchronizing", marker: "{6}", continuation: true},
		{name: "non-synchronizing", marker: "{6+}"},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := bufio.NewReader(strings.NewReader("a001 LOGIN user " + test.marker + "\r\nsecret\r\n"))
			var continuations []string
			tag, name, args, err := readCommand(reader, func(line string, _ ...any) error {
				continuations = append(continuations, line)
				return nil
			}, commandLimits{lineBytes: 1024, literalBytes: 8, appendLiteralBytes: 64})
			if err != nil {
				t.Fatal(err)
			}
			if tag != "a001" || name != "LOGIN" || len(args) != 2 || args[1].kind != literalTok || args[1].value != "secret" {
				t.Fatalf("readCommand() = %q %q %#v", tag, name, args)
			}
			if got := len(continuations) > 0; got != test.continuation {
				t.Fatalf("continuation sent = %t, want %t", got, test.continuation)
			}
			if test.continuation && continuations[0] != "+ Ready for literal data" {
				t.Fatalf("continuation = %#v", continuations)
			}
		})
	}
}

func TestReadCommandUsesAPPENDLiteralLimit(t *testing.T) {
	limits := commandLimits{lineBytes: 1024, literalBytes: 3, appendLiteralBytes: 4}
	reader := bufio.NewReader(strings.NewReader("a001 APPEND INBOX {4}\r\ndata\r\n"))
	tag, name, args, err := readCommand(reader, func(string, ...any) error { return nil }, limits)
	if err != nil {
		t.Fatal(err)
	}
	if tag != "a001" || name != "APPEND" || len(args) != 2 || args[1].kind != literalTok || args[1].value != "data" {
		t.Fatalf("APPEND literal tokens = %q %q %#v", tag, name, args)
	}

	reader = bufio.NewReader(strings.NewReader("a002 LOGIN user {4}\r\ndata\r\n"))
	continuationSent := false
	_, _, _, err = readCommand(reader, func(string, ...any) error {
		continuationSent = true
		return nil
	}, limits)
	if err != errLiteralTooLarge || continuationSent {
		t.Fatalf("oversized synchronizing literal: error=%v continuation=%t", err, continuationSent)
	}
}

func TestReadCommandRejectsOversizedNonSynchronizingLiteral(t *testing.T) {
	reader := bufio.NewReader(strings.NewReader("a001 LOGIN user {4+}\r\ndata\r\n"))
	_, _, _, err := readCommand(reader, func(string, ...any) error { return nil }, commandLimits{lineBytes: 1024, literalBytes: 3, appendLiteralBytes: 64})
	if err != errNonSyncLiteralTooLarge {
		t.Fatalf("oversized non-synchronizing literal error = %v", err)
	}
}

func TestReadCommandRejectsMalformedQuotedStringsAndLists(t *testing.T) {
	for _, line := range []string{
		`a001 LOGIN user "bad\qquote"`,
		"a001 SEARCH (UNSEEN\r\n",
		"a001 SEARCH UNSEEN)\r\n",
	} {
		t.Run(line, func(t *testing.T) {
			reader := bufio.NewReader(strings.NewReader(line + "\r\n"))
			_, _, _, err := readCommand(reader, func(string, ...any) error { return nil }, commandLimits{lineBytes: 1024, literalBytes: 1024, appendLiteralBytes: 1024})
			if err != errCommandSyntax {
				t.Fatalf("readCommand(%q) error = %v, want syntax error", line, err)
			}
		})
	}
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
