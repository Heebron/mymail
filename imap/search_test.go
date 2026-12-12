package imap

import "testing"

func TestParseSearchKeysSupportsNestedBooleanCriteria(t *testing.T) {
	for _, tokens := range [][]string{
		{"UNSEEN"},
		{"1:3", "NOT", "SEEN"},
		{"OR", "FROM", "sender@example.test", "SUBJECT", "invoice"},
		{"AND", "FROM", "sender@example.test", "NOT", "DELETED"},
		{"(", "UNSEEN", "OR", "DELETED", "RECENT", ")"},
		{"HEADER", "X-Test", "blue", "BODY", "notice", "TEXT", "message"},
		{"UID", "10:20"},
		{"SINCE", "1-Jan-2026", "BEFORE", "31-Dec-2026"},
		{"SENTSINCE", "1-Jan-2026", "SENTBEFORE", "31-Dec-2026"},
	} {
		t.Run(stringsForTest(tokens), func(t *testing.T) {
			if _, err := parseSearchKeys(tokens); err != nil {
				t.Fatalf("parseSearchKeys(%v) error = %v", tokens, err)
			}
		})
	}
}

func TestParseSearchKeysRejectsMalformedCriteria(t *testing.T) {
	for _, tokens := range [][]string{
		nil,
		{"OR", "FROM", "sender@example.test"},
		{"HEADER", "SUBJECT"},
		{"SINCE", "32-Jan-2026"},
		{"1:0"},
		{"1::2"},
		{"UNSEEN", ")"},
		{"UNKNOWN"},
	} {
		t.Run(stringsForTest(tokens), func(t *testing.T) {
			if _, err := parseSearchKeys(tokens); err == nil {
				t.Fatalf("parseSearchKeys(%v) succeeded, want syntax error", tokens)
			}
		})
	}
}

func TestValidSequenceSet(t *testing.T) {
	for _, test := range []struct {
		set  string
		want bool
	}{
		{set: "1", want: true},
		{set: "1:3,5,*", want: true},
		{set: "3:1", want: true},
		{set: "", want: false},
		{set: "0", want: false},
		{set: "1,,3", want: false},
		{set: "1:2:3", want: false},
	} {
		if got := validSequenceSet(test.set); got != test.want {
			t.Errorf("validSequenceSet(%q) = %t, want %t", test.set, got, test.want)
		}
	}
}

func stringsForTest(values []string) string {
	if len(values) == 0 {
		return "empty"
	}
	result := values[0]
	for _, value := range values[1:] {
		result += " " + value
	}
	return result
}
