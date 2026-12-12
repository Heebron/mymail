package imap

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var errFetchSyntax = errors.New("invalid FETCH data items")

type fetchItemKind byte

const (
	fetchFlags fetchItemKind = iota
	fetchInternalDate
	fetchRFC822Size
	fetchUID
	fetchEnvelopeItem
	fetchBodyStructureItem
	fetchRFC822
	fetchRFC822Header
	fetchRFC822Text
	fetchBodySection
)

type fetchItem struct {
	kind     fetchItemKind
	label    string
	section  string
	peek     bool
	markSeen bool
	partial  bool
	offset   int
	count    int
}

type fetchResponsePart struct {
	value   string
	label   string
	data    []byte
	literal bool
}

func parseFetchItems(tokens []string) ([]fetchItem, error) {
	values, err := normalizeFetchItemTokens(tokens)
	if err != nil || len(values) == 0 {
		return nil, errFetchSyntax
	}
	var items []fetchItem
	for _, value := range values {
		upper := strings.ToUpper(value)
		switch upper {
		case "ALL":
			items = append(items, macroFetchItems("FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE")...)
		case "FAST":
			items = append(items, macroFetchItems("FLAGS", "INTERNALDATE", "RFC822.SIZE")...)
		case "FULL":
			items = append(items, macroFetchItems("FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY")...)
		case "FLAGS":
			items = append(items, fetchItem{kind: fetchFlags, label: "FLAGS"})
		case "INTERNALDATE":
			items = append(items, fetchItem{kind: fetchInternalDate, label: "INTERNALDATE"})
		case "RFC822.SIZE":
			items = append(items, fetchItem{kind: fetchRFC822Size, label: "RFC822.SIZE"})
		case "UID":
			items = append(items, fetchItem{kind: fetchUID, label: "UID"})
		case "ENVELOPE":
			items = append(items, fetchItem{kind: fetchEnvelopeItem, label: "ENVELOPE"})
		case "BODY":
			items = append(items, fetchItem{kind: fetchBodyStructureItem, label: "BODY"})
		case "BODYSTRUCTURE":
			items = append(items, fetchItem{kind: fetchBodyStructureItem, label: "BODYSTRUCTURE"})
		case "RFC822":
			items = append(items, fetchItem{kind: fetchRFC822, label: "RFC822"})
		case "RFC822.HEADER":
			items = append(items, fetchItem{kind: fetchRFC822Header, label: "RFC822.HEADER"})
		case "RFC822.TEXT":
			items = append(items, fetchItem{kind: fetchRFC822Text, label: "RFC822.TEXT"})
		default:
			item, ok := parseFetchBodyItem(value)
			if !ok {
				return nil, errFetchSyntax
			}
			items = append(items, item)
		}
	}
	return items, nil
}

func macroFetchItems(names ...string) []fetchItem {
	items := make([]fetchItem, 0, len(names))
	for _, name := range names {
		item, ok := parseFetchBodyItem(name)
		if !ok {
			item = fetchItem{label: name}
			switch name {
			case "FLAGS":
				item.kind = fetchFlags
			case "INTERNALDATE":
				item.kind = fetchInternalDate
			case "RFC822.SIZE":
				item.kind = fetchRFC822Size
			case "ENVELOPE":
				item.kind = fetchEnvelopeItem
			case "BODY":
				item.kind = fetchBodyStructureItem
			}
		}
		items = append(items, item)
	}
	return items
}

func parseFetchBodyItem(value string) (fetchItem, bool) {
	upper := strings.ToUpper(value)
	peek := strings.HasPrefix(upper, "BODY.PEEK[")
	prefix := "BODY["
	if peek {
		prefix = "BODY.PEEK["
	} else if !strings.HasPrefix(upper, prefix) {
		return fetchItem{}, false
	}
	open := len(prefix) - 1
	closeOffset := strings.IndexByte(value[open+1:], ']')
	if closeOffset < 0 {
		return fetchItem{}, false
	}
	close := open + 1 + closeOffset
	section := value[open+1 : close]
	remainder := value[close+1:]
	item := fetchItem{
		kind:     fetchBodySection,
		label:    "BODY[" + strings.ToUpper(section) + "]",
		section:  section,
		peek:     peek,
		markSeen: !peek,
	}
	if remainder == "" {
		return item, true
	}
	if len(remainder) < 4 || remainder[0] != '<' || remainder[len(remainder)-1] != '>' {
		return fetchItem{}, false
	}
	parts := strings.Split(remainder[1:len(remainder)-1], ".")
	if len(parts) != 2 {
		return fetchItem{}, false
	}
	offset, err := strconv.ParseUint(parts[0], 10, 63)
	if err != nil {
		return fetchItem{}, false
	}
	count, err := strconv.ParseUint(parts[1], 10, 63)
	if err != nil {
		return fetchItem{}, false
	}
	item.partial = true
	item.offset = int(offset)
	item.count = int(count)
	item.label += fmt.Sprintf("<%d>", item.offset)
	return item, true
}

func normalizeFetchItemTokens(tokens []string) ([]string, error) {
	if len(tokens) == 0 {
		return nil, errFetchSyntax
	}
	if tokens[0] == "(" {
		if len(tokens) < 3 || tokens[len(tokens)-1] != ")" {
			return nil, errFetchSyntax
		}
		return tokens[1 : len(tokens)-1], nil
	}
	if len(tokens) == 1 && strings.HasPrefix(tokens[0], "(") && strings.HasSuffix(tokens[0], ")") {
		return splitFetchItemString(tokens[0][1 : len(tokens[0])-1])
	}
	if len(tokens) != 1 {
		return nil, errFetchSyntax
	}
	return tokens, nil
}

func splitFetchItemString(value string) ([]string, error) {
	var values []string
	start := -1
	bracketDepth := 0
	quoted := false
	escaped := false
	for index := 0; index < len(value); index++ {
		character := value[index]
		if quoted {
			if escaped {
				escaped = false
			} else if character == '\\' {
				escaped = true
			} else if character == '"' {
				quoted = false
			}
			continue
		}
		if character == '"' {
			quoted = true
			if start < 0 {
				start = index
			}
			continue
		}
		switch character {
		case '[':
			bracketDepth++
		case ']':
			bracketDepth--
			if bracketDepth < 0 {
				return nil, errFetchSyntax
			}
		case ' ', '\t':
			if bracketDepth == 0 && start >= 0 {
				values = append(values, value[start:index])
				start = -1
			}
		}
		if character != ' ' && character != '\t' && start < 0 {
			start = index
		}
	}
	if quoted || bracketDepth != 0 {
		return nil, errFetchSyntax
	}
	if start >= 0 {
		values = append(values, value[start:])
	}
	return values, nil
}
