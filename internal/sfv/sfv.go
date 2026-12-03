// Package sfv is the subset of HTTP Structured Field Values (RFC 8941 / RFC 9651) agentkey
// needs: serializing strings and byte sequences, and parsing dictionaries (Signature-Error,
// AAuth-Requirement, Signature-Key).
package sfv

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Token is a bare-word value (`jwt`, `invalid_input`).
type Token string

// Item is a bare item with parameters.
type Item struct {
	Value  any // Token, string, int64, float64, bool, []byte
	Params Params
}

// InnerList is a list of items with parameters.
type InnerList struct {
	Items  []Item
	Params Params
}

// Params are ordered key/value parameters.
type Params []Param

// Param is one parameter.
type Param struct {
	Key   string
	Value any
}

// Get returns a parameter's value.
func (p Params) Get(key string) (any, bool) {
	for _, kv := range p {
		if kv.Key == key {
			return kv.Value, true
		}
	}
	return nil, false
}

// Member is one dictionary member: an Item or an InnerList.
type Member struct {
	Key   string
	Value any
}

// Dictionary is an ordered dictionary.
type Dictionary []Member

// Get returns a member by key (the last one, as RFC 8941 overwrites duplicates).
func (d Dictionary) Get(key string) (any, bool) {
	for i := len(d) - 1; i >= 0; i-- {
		if d[i].Key == key {
			return d[i].Value, true
		}
	}
	return nil, false
}

// String serializes a String (RFC 8941 §4.1.6): quoted, with \ and " escaped; printable ASCII only.
func String(s string) (string, error) {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return "", fmt.Errorf("sfv: string has a non-printable character at %d", i)
		}
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String(), nil
}

// MustString is String for values known to be printable ASCII (JWTs, base64url).
func MustString(s string) string {
	out, err := String(s)
	if err != nil {
		panic(err)
	}
	return out
}

// ByteSequence serializes bytes as :standard-base64: (RFC 8941 §4.1.8).
func ByteSequence(b []byte) string { return ":" + base64.StdEncoding.EncodeToString(b) + ":" }

// ParseDictionary parses a Dictionary field value (several field lines joined with ", ").
func ParseDictionary(s string) (Dictionary, error) {
	p := &parser{s: s}
	p.ows()
	var d Dictionary
	for !p.eof() {
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		var val any
		if !p.eof() && p.peek() == '=' {
			p.i++
			val, err = p.itemOrInnerList()
			if err != nil {
				return nil, err
			}
		} else { // a bare key means true
			params, err := p.params()
			if err != nil {
				return nil, err
			}
			val = Item{Value: true, Params: params}
		}
		d = append(d, Member{Key: key, Value: val})
		p.ows()
		if p.eof() {
			return d, nil
		}
		if p.peek() != ',' {
			return nil, p.errorf("expected ','")
		}
		p.i++
		p.ows()
		if p.eof() {
			return nil, p.errorf("trailing ','")
		}
	}
	return d, nil
}

type parser struct {
	s string
	i int
}

func (p *parser) eof() bool  { return p.i >= len(p.s) }
func (p *parser) peek() byte { return p.s[p.i] }
func (p *parser) errorf(format string, a ...any) error {
	return fmt.Errorf("sfv: at %d: %s", p.i, fmt.Sprintf(format, a...))
}

func (p *parser) ows() {
	for !p.eof() && (p.peek() == ' ' || p.peek() == '\t') {
		p.i++
	}
}

func (p *parser) sp() {
	for !p.eof() && p.peek() == ' ' {
		p.i++
	}
}

func (p *parser) key() (string, error) {
	if p.eof() || !(p.peek() == '*' || (p.peek() >= 'a' && p.peek() <= 'z')) {
		return "", p.errorf("expected a key")
	}
	start := p.i
	for !p.eof() {
		c := p.peek()
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*' {
			p.i++
			continue
		}
		break
	}
	return p.s[start:p.i], nil
}

func (p *parser) itemOrInnerList() (any, error) {
	if !p.eof() && p.peek() == '(' {
		return p.innerList()
	}
	return p.item()
}

func (p *parser) innerList() (InnerList, error) {
	p.i++ // (
	var l InnerList
	for {
		p.sp()
		if p.eof() {
			return l, p.errorf("unterminated inner list")
		}
		if p.peek() == ')' {
			p.i++
			params, err := p.params()
			l.Params = params
			return l, err
		}
		it, err := p.item()
		if err != nil {
			return l, err
		}
		l.Items = append(l.Items, it)
		if !p.eof() && p.peek() != ' ' && p.peek() != ')' {
			return l, p.errorf("expected ' ' or ')'")
		}
	}
}

func (p *parser) item() (Item, error) {
	v, err := p.bareItem()
	if err != nil {
		return Item{}, err
	}
	params, err := p.params()
	return Item{Value: v, Params: params}, err
}

func (p *parser) params() (Params, error) {
	var ps Params
	for !p.eof() && p.peek() == ';' {
		p.i++
		p.sp()
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		var v any = true
		if !p.eof() && p.peek() == '=' {
			p.i++
			if v, err = p.bareItem(); err != nil {
				return nil, err
			}
		}
		ps = append(ps, Param{Key: k, Value: v})
	}
	return ps, nil
}

func (p *parser) bareItem() (any, error) {
	if p.eof() {
		return nil, p.errorf("expected an item")
	}
	switch c := p.peek(); {
	case c == '"':
		return p.str()
	case c == ':':
		return p.bytes()
	case c == '?':
		p.i++
		if p.eof() || (p.peek() != '0' && p.peek() != '1') {
			return nil, p.errorf("bad boolean")
		}
		b := p.peek() == '1'
		p.i++
		return b, nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case c == '*' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		return p.token(), nil
	}
	return nil, p.errorf("unexpected %q", p.peek())
}

func (p *parser) str() (string, error) {
	p.i++ // "
	var b strings.Builder
	for !p.eof() {
		c := p.peek()
		p.i++
		switch {
		case c == '\\':
			if p.eof() || (p.peek() != '"' && p.peek() != '\\') {
				return "", p.errorf("bad escape")
			}
			b.WriteByte(p.peek())
			p.i++
		case c == '"':
			return b.String(), nil
		case c < 0x20 || c > 0x7e:
			return "", p.errorf("bad character in string")
		default:
			b.WriteByte(c)
		}
	}
	return "", errors.New("sfv: unterminated string")
}

func (p *parser) bytes() ([]byte, error) {
	p.i++ // :
	end := strings.IndexByte(p.s[p.i:], ':')
	if end < 0 {
		return nil, p.errorf("unterminated byte sequence")
	}
	raw := p.s[p.i : p.i+end]
	p.i += end + 1
	return base64.StdEncoding.DecodeString(raw)
}

func (p *parser) token() Token {
	start := p.i
	for !p.eof() {
		c := p.peek()
		if c <= 0x20 || c >= 0x7f || strings.IndexByte(`"(),;<=>?@[\]{}`, c) >= 0 {
			break
		}
		p.i++
	}
	return Token(p.s[start:p.i])
}

func (p *parser) number() (any, error) {
	start := p.i
	if p.peek() == '-' {
		p.i++
	}
	dot := false
	for !p.eof() {
		c := p.peek()
		if c >= '0' && c <= '9' {
			p.i++
		} else if c == '.' && !dot {
			dot = true
			p.i++
		} else {
			break
		}
	}
	text := p.s[start:p.i]
	if dot {
		return strconv.ParseFloat(text, 64)
	}
	return strconv.ParseInt(text, 10, 64)
}

// Strings returns an inner list's string items (for required_input).
func Strings(v any) []string {
	l, ok := v.(InnerList)
	if !ok {
		return nil
	}
	var out []string
	for _, it := range l.Items {
		if s, ok := it.Value.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
