package imap

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	netmail "net/mail"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"

	"mymail/maildir"
)

var errSearchSyntax = errors.New("invalid SEARCH criteria")

type searchExpr struct {
	key   string
	value string
	field string
	left  *searchExpr
	right *searchExpr
}

type searchParser struct {
	tokens []string
	index  int
}

func parseSearchKeys(tokens []string) (*searchExpr, error) {
	if len(tokens) == 0 {
		return nil, errSearchSyntax
	}
	parser := searchParser{tokens: tokens}
	expression, err := parser.parseSequence(false)
	if err != nil || parser.index != len(tokens) {
		return nil, errSearchSyntax
	}
	return expression, nil
}

func (parser *searchParser) parseSequence(inList bool) (*searchExpr, error) {
	var result *searchExpr
	for parser.index < len(parser.tokens) {
		if parser.tokens[parser.index] == ")" {
			if !inList {
				return nil, errSearchSyntax
			}
			break
		}
		item, err := parser.parseOne()
		if err != nil {
			return nil, err
		}
		result = combineSearch("AND", result, item)
	}
	if result == nil {
		return nil, errSearchSyntax
	}
	return result, nil
}

func (parser *searchParser) parseOne() (*searchExpr, error) {
	if parser.index >= len(parser.tokens) {
		return nil, errSearchSyntax
	}
	value := parser.tokens[parser.index]
	parser.index++
	upper := strings.ToUpper(value)
	switch upper {
	case "(":
		expression, err := parser.parseSequence(true)
		if err != nil || parser.index >= len(parser.tokens) || parser.tokens[parser.index] != ")" {
			return nil, errSearchSyntax
		}
		parser.index++
		return expression, nil
	case "NOT":
		child, err := parser.parseOne()
		if err != nil {
			return nil, errSearchSyntax
		}
		return &searchExpr{key: "NOT", left: child}, nil
	case "OR", "AND":
		left, err := parser.parseOne()
		if err != nil {
			return nil, errSearchSyntax
		}
		right, err := parser.parseOne()
		if err != nil {
			return nil, errSearchSyntax
		}
		return &searchExpr{key: upper, left: left, right: right}, nil
	case "ALL", "ANSWERED", "DELETED", "DRAFT", "FLAGGED", "NEW", "OLD", "RECENT", "SEEN", "UNANSWERED", "UNDELETED", "UNDRAFT", "UNFLAGGED", "UNSEEN":
		return &searchExpr{key: upper}, nil
	case "BCC", "BODY", "CC", "FROM", "KEYWORD", "LARGER", "ON", "SENTBEFORE", "SENTON", "SENTSINCE", "SINCE", "SMALLER", "SUBJECT", "TEXT", "TO", "UID", "UNKEYWORD", "BEFORE":
		operand, err := parser.nextOperand()
		if err != nil {
			return nil, errSearchSyntax
		}
		if upper == "LARGER" || upper == "SMALLER" {
			if _, err := strconv.ParseUint(operand, 10, 64); err != nil {
				return nil, errSearchSyntax
			}
		}
		if upper == "BEFORE" || upper == "ON" || upper == "SINCE" || upper == "SENTBEFORE" || upper == "SENTON" || upper == "SENTSINCE" {
			if _, ok := parseSearchDate(operand); !ok {
				return nil, errSearchSyntax
			}
		}
		return &searchExpr{key: upper, value: operand}, nil
	case "HEADER":
		field, err := parser.nextOperand()
		if err != nil || field == "" {
			return nil, errSearchSyntax
		}
		value, err := parser.nextOperand()
		if err != nil {
			return nil, errSearchSyntax
		}
		return &searchExpr{key: "HEADER", field: field, value: value}, nil
	default:
		if validSequenceSet(value) {
			return &searchExpr{key: "SEQUENCE", value: value}, nil
		}
		return nil, errSearchSyntax
	}
}

func (parser *searchParser) nextOperand() (string, error) {
	if parser.index >= len(parser.tokens) || parser.tokens[parser.index] == "(" || parser.tokens[parser.index] == ")" {
		return "", errSearchSyntax
	}
	value := parser.tokens[parser.index]
	parser.index++
	return value, nil
}

func combineSearch(key string, left, right *searchExpr) *searchExpr {
	if left == nil {
		return right
	}
	return &searchExpr{key: key, left: left, right: right}
}

func validSequenceSet(set string) bool {
	if set == "" {
		return false
	}
	for _, element := range strings.Split(set, ",") {
		if element == "" {
			return false
		}
		bounds := strings.Split(element, ":")
		if len(bounds) > 2 {
			return false
		}
		for _, bound := range bounds {
			if bound == "*" {
				continue
			}
			number, err := strconv.ParseUint(bound, 10, 32)
			if err != nil || number == 0 {
				return false
			}
		}
	}
	return true
}

func parseSearchDate(value string) (time.Time, bool) {
	parts := strings.Split(value, "-")
	if len(parts) != 3 || len(parts[2]) != 4 {
		return time.Time{}, false
	}
	day, err := strconv.Atoi(parts[0])
	if err != nil || day < 1 || day > 31 {
		return time.Time{}, false
	}
	month, ok := map[string]time.Month{
		"JAN": time.January, "FEB": time.February, "MAR": time.March,
		"APR": time.April, "MAY": time.May, "JUN": time.June,
		"JUL": time.July, "AUG": time.August, "SEP": time.September,
		"OCT": time.October, "NOV": time.November, "DEC": time.December,
	}[strings.ToUpper(parts[1])]
	if !ok {
		return time.Time{}, false
	}
	year, err := strconv.Atoi(parts[2])
	if err != nil || year < 1 {
		return time.Time{}, false
	}
	date := time.Date(year, month, day, 0, 0, 0, 0, time.Local)
	if date.Day() != day || date.Month() != month {
		return time.Time{}, false
	}
	return date, true
}

type searchMessage struct {
	store       *maildir.Store
	mailbox     string
	message     maildir.Message
	sequence    int
	sequenceMax int
	uidMax      uint32
	recent      map[uint32]bool
	header      netmail.Header
	headerRead  bool
	headerErr   error
	data        []byte
	dataRead    bool
	dataErr     error
}

func (message *searchMessage) readHeader() (netmail.Header, error) {
	if message.headerRead {
		return message.header, message.headerErr
	}
	message.headerRead = true
	file, err := os.Open(message.message.Path)
	if err != nil {
		message.headerErr = err
		return nil, err
	}
	parsed, err := netmail.ReadMessage(bufio.NewReader(file))
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		message.headerErr = err
		return nil, err
	}
	message.header = parsed.Header
	return message.header, nil
}

func (message *searchMessage) readData() ([]byte, error) {
	if message.dataRead {
		return message.data, message.dataErr
	}
	message.dataRead = true
	message.data, message.dataErr = message.store.Read(message.message)
	return message.data, message.dataErr
}

func (expr *searchExpr) matches(message *searchMessage, uidCommand bool) bool {
	if expr == nil {
		return false
	}
	switch expr.key {
	case "AND":
		return expr.left.matches(message, uidCommand) && expr.right.matches(message, uidCommand)
	case "OR":
		return expr.left.matches(message, uidCommand) || expr.right.matches(message, uidCommand)
	case "NOT":
		return !expr.left.matches(message, uidCommand)
	case "ALL":
		return true
	case "ANSWERED":
		return message.message.Flags['R']
	case "UNANSWERED":
		return !message.message.Flags['R']
	case "DELETED":
		return message.message.Flags['D']
	case "UNDELETED":
		return !message.message.Flags['D']
	case "DRAFT":
		return message.message.Flags['T']
	case "UNDRAFT":
		return !message.message.Flags['T']
	case "FLAGGED":
		return message.message.Flags['F']
	case "UNFLAGGED":
		return !message.message.Flags['F']
	case "SEEN":
		return message.message.Flags['S']
	case "UNSEEN":
		return !message.message.Flags['S']
	case "RECENT":
		return message.isRecent()
	case "OLD":
		return !message.isRecent()
	case "NEW":
		return message.isRecent() && !message.message.Flags['S']
	case "SEQUENCE":
		if uidCommand {
			return searchSetContains(expr.value, uint64(message.message.UID), uint64(message.uidMax))
		}
		return searchSetContains(expr.value, uint64(message.sequence), uint64(message.sequenceMax))
	case "UID":
		return searchSetContains(expr.value, uint64(message.message.UID), uint64(message.uidMax))
	case "LARGER":
		size, _ := strconv.ParseUint(expr.value, 10, 64)
		return uint64(maxInt64(0, message.message.Size)) > size
	case "SMALLER":
		size, _ := strconv.ParseUint(expr.value, 10, 64)
		return uint64(maxInt64(0, message.message.Size)) < size
	case "BEFORE", "ON", "SINCE":
		date, _ := parseSearchDate(expr.value)
		return compareSearchDate(message.message.InternalDate, date, expr.key)
	case "SENTBEFORE", "SENTON", "SENTSINCE":
		header, err := message.readHeader()
		if err != nil {
			return false
		}
		sent, err := netmail.ParseDate(header.Get("Date"))
		if err != nil {
			return false
		}
		date, _ := parseSearchDate(expr.value)
		return compareSearchDate(sent, date, strings.TrimPrefix(expr.key, "SENT"))
	case "BCC", "CC", "FROM", "SUBJECT", "TO":
		header, err := message.readHeader()
		if err != nil {
			return false
		}
		return containsFold(header.Get(expr.key), expr.value)
	case "HEADER":
		header, err := message.readHeader()
		if err != nil {
			return false
		}
		for _, value := range header[textproto.CanonicalMIMEHeaderKey(expr.field)] {
			if containsFold(value, expr.value) {
				return true
			}
		}
		return false
	case "BODY":
		data, err := message.readData()
		if err != nil {
			return false
		}
		return containsFold(string(searchBody(data)), expr.value)
	case "TEXT":
		data, err := message.readData()
		return err == nil && containsFold(string(data), expr.value)
	case "KEYWORD":
		return false
	case "UNKEYWORD":
		return true
	default:
		return false
	}
}

func (message *searchMessage) isRecent() bool {
	return messageIsRecent(message.message, message.recent)
}

func searchBody(data []byte) []byte {
	if separator := bytes.Index(data, []byte("\r\n\r\n")); separator >= 0 {
		return data[separator+4:]
	}
	if separator := bytes.Index(data, []byte("\n\n")); separator >= 0 {
		return data[separator+2:]
	}
	return nil
}

func searchSetContains(set string, value, highest uint64) bool {
	for _, element := range strings.Split(set, ",") {
		bounds := strings.Split(element, ":")
		start, ok := searchSetBound(bounds[0], highest)
		if !ok {
			continue
		}
		end := start
		if len(bounds) == 2 {
			end, ok = searchSetBound(bounds[1], highest)
			if !ok {
				continue
			}
		}
		if start > end {
			start, end = end, start
		}
		if value >= start && value <= end {
			return true
		}
	}
	return false
}

func searchSetBound(value string, highest uint64) (uint64, bool) {
	if value == "*" {
		return highest, highest != 0
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return parsed, err == nil && parsed > 0
}

func compareSearchDate(value, date time.Time, key string) bool {
	valueDay := time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, date.Location())
	switch key {
	case "BEFORE":
		return valueDay.Before(date)
	case "SINCE":
		return !valueDay.Before(date)
	case "ON":
		return valueDay.Equal(date)
	default:
		return false
	}
}

func containsFold(value, query string) bool {
	return strings.Contains(strings.ToLower(value), strings.ToLower(query))
}

func maxInt64(minimum, value int64) int64 {
	if value < minimum {
		return minimum
	}
	return value
}

func (expr *searchExpr) String() string {
	if expr == nil {
		return "<nil>"
	}
	if expr.left == nil && expr.right == nil {
		return fmt.Sprintf("%s %s %s", expr.key, expr.field, expr.value)
	}
	return fmt.Sprintf("%s(%s)(%s)", expr.key, expr.left, expr.right)
}
