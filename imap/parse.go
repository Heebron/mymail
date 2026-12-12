package imap

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

var (
	errCommandSyntax          = errors.New("invalid IMAP command syntax")
	errLiteralTooLarge        = errors.New("IMAP literal too large")
	errNonSyncLiteralTooLarge = errors.New("non-synchronizing IMAP literal too large")
)

type tokenKind byte

const (
	atomTok tokenKind = iota
	quotedTok
	literalTok
	listTok
)

type token struct {
	kind  tokenKind
	value string
	list  []token
}

type commandLimits struct {
	lineBytes          int
	literalBytes       int
	appendLiteralBytes int
}

type commandParser struct {
	root  []token
	stack []*[]token
}

func readCommand(reader *bufio.Reader, write func(string, ...any) error, limits commandLimits) (tag, name string, args []token, err error) {
	if limits.lineBytes <= 0 {
		limits.lineBytes = maxAuthenticatedIMAPLineBytes
	}
	if limits.literalBytes <= 0 {
		limits.literalBytes = limits.lineBytes
	}
	if limits.appendLiteralBytes <= 0 {
		limits.appendLiteralBytes = maxAppendLiteralBytes
	}
	parser := commandParser{}
	parser.stack = append(parser.stack, &parser.root)
	for {
		line, readErr := readLimitedLine(reader, limits.lineBytes)
		if readErr != nil {
			tag, name, args = parser.commandParts()
			return tag, name, args, readErr
		}
		literalSize, nonSynchronizing, hasLiteral, parseErr := parser.parseSegment(line)
		if parseErr != nil {
			tag, name, args = parser.commandParts()
			return tag, name, args, parseErr
		}
		if !hasLiteral {
			if len(parser.stack) != 1 {
				tag, name, args = parser.commandParts()
				return tag, name, args, errCommandSyntax
			}
			tag, name, args = parser.commandParts()
			return tag, name, args, nil
		}

		tag, name, args = parser.commandParts()
		literalLimit := limits.literalBytes
		if strings.EqualFold(name, "APPEND") {
			literalLimit = limits.appendLiteralBytes
		}
		if literalSize > literalLimit {
			if nonSynchronizing {
				return tag, name, args, errNonSyncLiteralTooLarge
			}
			return tag, name, args, errLiteralTooLarge
		}
		if !nonSynchronizing {
			if err := write("+ Ready for literal data"); err != nil {
				return tag, name, args, err
			}
		}
		literal := make([]byte, literalSize)
		if _, err := io.ReadFull(reader, literal); err != nil {
			return tag, name, args, err
		}
		parser.add(token{kind: literalTok, value: string(literal)})
	}
}

func (parser *commandParser) parseSegment(line string) (literalSize int, nonSynchronizing, hasLiteral bool, err error) {
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	for index := 0; index < len(line); {
		if line[index] == ' ' || line[index] == '\t' {
			index++
			continue
		}
		switch line[index] {
		case '(':
			parser.openList()
			index++
		case ')':
			if len(parser.stack) == 1 {
				return 0, false, false, errCommandSyntax
			}
			parser.stack = parser.stack[:len(parser.stack)-1]
			index++
		case '"':
			value, next, ok := parseQuotedString(line, index+1)
			if !ok {
				return 0, false, false, errCommandSyntax
			}
			parser.add(token{kind: quotedTok, value: value})
			index = next
		case '{':
			end := strings.IndexByte(line[index:], '}')
			if end < 0 {
				return 0, false, false, errCommandSyntax
			}
			end += index
			marker := line[index : end+1]
			if strings.TrimSpace(line[end+1:]) != "" {
				return 0, false, false, errCommandSyntax
			}
			size, plus, ok := parseLiteral(marker)
			if !ok {
				return 0, false, false, errCommandSyntax
			}
			return size, plus, true, nil
		default:
			start := index
			bracketDepth := 0
			for index < len(line) {
				character := line[index]
				if bracketDepth > 0 {
					switch character {
					case '[':
						bracketDepth++
					case ']':
						bracketDepth--
					}
					index++
					continue
				}
				switch character {
				case ' ', '\t', '(', ')':
					goto atomDone
				case '[':
					bracketDepth = 1
				}
				index++
			}
		atomDone:
			if bracketDepth != 0 || index == start {
				return 0, false, false, errCommandSyntax
			}
			parser.add(token{kind: atomTok, value: line[start:index]})
		}
	}
	return 0, false, false, nil
}

func parseQuotedString(line string, index int) (string, int, bool) {
	var value strings.Builder
	for index < len(line) {
		character := line[index]
		index++
		switch character {
		case '"':
			return value.String(), index, true
		case '\\':
			if index == len(line) || (line[index] != '"' && line[index] != '\\') {
				return "", 0, false
			}
			value.WriteByte(line[index])
			index++
		default:
			value.WriteByte(character)
		}
	}
	return "", 0, false
}

func (parser *commandParser) add(value token) {
	current := parser.stack[len(parser.stack)-1]
	*current = append(*current, value)
}

func (parser *commandParser) openList() {
	parser.add(token{kind: listTok})
	current := parser.stack[len(parser.stack)-1]
	list := &(*current)[len(*current)-1].list
	parser.stack = append(parser.stack, list)
}

func (parser *commandParser) commandParts() (tag, name string, args []token) {
	if len(parser.root) > 0 {
		tag = parser.root[0].value
	}
	if len(parser.root) > 1 {
		name = parser.root[1].value
	}
	if len(parser.root) > 2 {
		args = parser.root[2:]
	}
	return tag, name, args
}

func tokensToStrings(tokens []token) []string {
	var values []string
	for _, value := range tokens {
		if value.kind != listTok {
			values = append(values, value.value)
			continue
		}
		values = append(values, "(")
		values = append(values, tokensToStrings(value.list)...)
		values = append(values, ")")
	}
	return values
}
