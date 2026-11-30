// Package jcs implements the JSON Canonicalization Scheme (RFC 8785) for the
// I-JSON subset used by HsuLab signed documents.
//
// Scope and deliberate limits:
//   - Numbers must be integers with magnitude at most 2^53-1. Non-integer numbers are
//     rejected instead of being formatted, so no ECMAScript float formatting is needed.
//     Signed documents carry timestamps as strings, so this costs nothing.
//   - Duplicate object keys are rejected. encoding/json would silently keep the last one.
//   - The input must be exactly one JSON value.
//   - Strings are re-encoded with the RFC 8785 escaping rules (only the mandatory
//     escapes, lowercase \u for other control characters). Invalid UTF-8 becomes U+FFFD,
//     which is why verifiers also require the signed bytes to equal their own canonical form.
//   - Object members are sorted by UTF-16 code units of their keys, as RFC 8785 requires.
package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf16"
)

// MaxSafeInteger is the largest integer magnitude allowed in signed documents (2^53-1).
const MaxSafeInteger = 1<<53 - 1

var integerPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

type kind uint8

const (
	kindObject kind = iota + 1
	kindArray
	kindString
	kindNumber
	kindBool
	kindNull
)

type value struct {
	kind    kind
	str     string
	num     string
	boolean bool
	items   []*value
	members []member
}

type member struct {
	key string
	val *value
}

// Canonicalize returns the RFC 8785 serialization of the single JSON value in data.
func Canonicalize(data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("jcs: trailing data after the JSON value")
	}
	var out bytes.Buffer
	encodeValue(&out, v)
	return out.Bytes(), nil
}

// Marshal encodes v with encoding/json and returns its canonical form.
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Canonicalize(raw)
}

func decodeValue(dec *json.Decoder) (*value, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("jcs: %w", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return decodeObject(dec)
		case '[':
			return decodeArray(dec)
		default:
			return nil, fmt.Errorf("jcs: unexpected delimiter %v", t)
		}
	case string:
		return &value{kind: kindString, str: t}, nil
	case json.Number:
		n, err := normalizeInteger(string(t))
		if err != nil {
			return nil, err
		}
		return &value{kind: kindNumber, num: n}, nil
	case bool:
		return &value{kind: kindBool, boolean: t}, nil
	case nil:
		return &value{kind: kindNull}, nil
	default:
		return nil, fmt.Errorf("jcs: unsupported token %T", tok)
	}
}

func decodeObject(dec *json.Decoder) (*value, error) {
	obj := &value{kind: kindObject}
	seen := map[string]struct{}{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("jcs: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("jcs: object key is not a string")
		}
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("jcs: duplicate object key %q", key)
		}
		seen[key] = struct{}{}
		v, err := decodeValue(dec)
		if err != nil {
			return nil, err
		}
		obj.members = append(obj.members, member{key: key, val: v})
	}
	if err := expectDelim(dec, '}'); err != nil {
		return nil, err
	}
	return obj, nil
}

func decodeArray(dec *json.Decoder) (*value, error) {
	arr := &value{kind: kindArray, items: []*value{}}
	for dec.More() {
		v, err := decodeValue(dec)
		if err != nil {
			return nil, err
		}
		arr.items = append(arr.items, v)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return arr, nil
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("jcs: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("jcs: expected %q", want)
	}
	return nil
}

// normalizeInteger accepts only JSON integers within the safe range and returns their
// canonical decimal form ("-0" becomes "0").
func normalizeInteger(s string) (string, error) {
	if !integerPattern.MatchString(s) {
		return "", fmt.Errorf("jcs: non-integer number %q is not allowed in signed documents", s)
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return "", fmt.Errorf("jcs: number %q out of range", s)
	}
	if n > MaxSafeInteger || n < -MaxSafeInteger {
		return "", fmt.Errorf("jcs: number %q exceeds 2^53-1", s)
	}
	return strconv.FormatInt(n, 10), nil
}

func encodeValue(buf *bytes.Buffer, v *value) {
	switch v.kind {
	case kindObject:
		members := slices.Clone(v.members)
		slices.SortFunc(members, func(a, b member) int { return compareUTF16(a.key, b.key) })
		buf.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, m.key)
			buf.WriteByte(':')
			encodeValue(buf, m.val)
		}
		buf.WriteByte('}')
	case kindArray:
		buf.WriteByte('[')
		for i, item := range v.items {
			if i > 0 {
				buf.WriteByte(',')
			}
			encodeValue(buf, item)
		}
		buf.WriteByte(']')
	case kindString:
		writeString(buf, v.str)
	case kindNumber:
		buf.WriteString(v.num)
	case kindBool:
		if v.boolean {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case kindNull:
		buf.WriteString("null")
	}
}

// compareUTF16 orders strings by UTF-16 code units, as RFC 8785 section 3.2.3 requires.
func compareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			if ua[i] < ub[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(ua) < len(ub):
		return -1
	case len(ua) > len(ub):
		return 1
	}
	return 0
}

func writeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}
