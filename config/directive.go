package config

// The directive syntax every configuration file is written in, in the style
// of nginx.conf:
//
//	# a comment
//	listen 127.0.0.1 18080;
//	email {
//	    to admin@example.com;
//	}
//	rule ssh-bad-users {
//	    filter ssh-bad-user bad-users='root|admin\d*';
//	    rate   2 in 10m;
//	}
//
// A file is a sequence of directives. A directive is a bare-word name, zero
// or more arguments, then ";" or a block "{ ... }" of further directives.
// An argument is a bare word, a "double-quoted" string (escapes \" and \\
// only; it may span lines), a 'literal' string (no escapes at all), or a
// name=value assignment with no spaces around "=". "#" starts a comment to
// the end of the line, outside quotes.
//
// The parser knows nothing about what a directive means. Each file's loader
// checks the directives it receives and gives errors in the file's own terms.

import (
	"fmt"
	"strings"
)

// ArgKind is how an argument was written.
type ArgKind int

const (
	ArgWord    ArgKind = iota // bare word
	ArgQuoted                 // "string"
	ArgLiteral                // 'string'
	ArgAssign                 // name=value
)

// Arg is one argument of a directive.
type Arg struct {
	Kind ArgKind
	Text string // the word or string; for ArgAssign, the name

	ValueKind ArgKind // ArgAssign only: how the value was written
	Value     string  // ArgAssign only: the value

	Raw     string // as written, for messages
	Line    int    // line the argument starts on
	EndLine int    // line it ends on (strings may span lines)
}

// Directive is one directive and, for a block, the directives inside it.
type Directive struct {
	Name      string
	Line      int
	Args      []Arg
	HasBlock  bool
	BlockLine int // line of "{"
	Children  []*Directive
}

// ParseError is a syntax error, with the line it was found on.
type ParseError struct {
	Line int
	Msg  string
}

func (e *ParseError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

// wordStop ends a bare word.
const wordStop = " \t\r\n;{}#="

type tokKind int

const (
	tokArg tokKind = iota
	tokSemi
	tokOpen
	tokClose
	tokEOF
)

type token struct {
	kind tokKind
	arg  Arg
	line int
}

type lexer struct {
	s    string
	i    int
	line int
}

func perr(line int, format string, a ...any) *ParseError {
	return &ParseError{Line: line, Msg: fmt.Sprintf(format, a...)}
}

func (lx *lexer) readQuoted() (string, error) {
	start := lx.line
	lx.i++ // opening "
	var b strings.Builder
	for {
		if lx.i >= len(lx.s) {
			return "", perr(start, `unterminated "..." string`)
		}
		c := lx.s[lx.i]
		switch {
		case c == '"':
			lx.i++
			return b.String(), nil
		case c == '\\' && lx.i+1 < len(lx.s) && (lx.s[lx.i+1] == '"' || lx.s[lx.i+1] == '\\'):
			b.WriteByte(lx.s[lx.i+1])
			lx.i += 2
			continue
		case c == '\n':
			lx.line++
		}
		b.WriteByte(c)
		lx.i++
	}
}

func (lx *lexer) readLiteral() (string, error) {
	start := lx.line
	lx.i++ // opening '
	from := lx.i
	for {
		if lx.i >= len(lx.s) {
			return "", perr(start, "unterminated '...' string")
		}
		c := lx.s[lx.i]
		if c == '\'' {
			v := lx.s[from:lx.i]
			lx.i++
			return v, nil
		}
		if c == '\n' {
			lx.line++
		}
		lx.i++
	}
}

func (lx *lexer) readWord() string {
	from := lx.i
	for lx.i < len(lx.s) && !strings.ContainsRune(wordStop, rune(lx.s[lx.i])) {
		lx.i++
	}
	return lx.s[from:lx.i]
}

// readValue reads a word, "string" or 'literal' starting at lx.i.
func (lx *lexer) readValue() (Arg, error) {
	a := Arg{Line: lx.line}
	from := lx.i
	var err error
	switch lx.s[lx.i] {
	case '"':
		a.Kind = ArgQuoted
		a.Text, err = lx.readQuoted()
	case '\'':
		a.Kind = ArgLiteral
		a.Text, err = lx.readLiteral()
	default:
		a.Kind = ArgWord
		a.Text = lx.readWord()
	}
	if err != nil {
		return a, err
	}
	a.Raw = lx.s[from:lx.i]
	a.EndLine = lx.line
	return a, nil
}

func (lx *lexer) next() (token, error) {
	for lx.i < len(lx.s) {
		c := lx.s[lx.i]
		if c == '\n' {
			lx.line++
			lx.i++
		} else if c == ' ' || c == '\t' || c == '\r' {
			lx.i++
		} else if c == '#' {
			for lx.i < len(lx.s) && lx.s[lx.i] != '\n' {
				lx.i++
			}
		} else {
			break
		}
	}
	t := token{line: lx.line}
	if lx.i >= len(lx.s) {
		t.kind = tokEOF
		return t, nil
	}
	switch c := lx.s[lx.i]; c {
	case ';':
		lx.i++
		t.kind = tokSemi
	case '{':
		lx.i++
		t.kind = tokOpen
	case '}':
		lx.i++
		t.kind = tokClose
	case '=':
		return t, perr(lx.line, `unexpected "="; write name=value with no spaces around "="`)
	default:
		from := lx.i
		a, err := lx.readValue()
		if err != nil {
			return t, err
		}
		if a.Kind == ArgWord && a.Text == "" {
			return t, perr(lx.line, "unexpected character %q", string(c))
		}
		if lx.i < len(lx.s) && lx.s[lx.i] == '=' {
			if a.Kind != ArgWord {
				return t, perr(lx.line, `unexpected "=" after a string; write name=value with a bare name`)
			}
			lx.i++
			if lx.i >= len(lx.s) || strings.ContainsRune(" \t\r\n;{}#=", rune(lx.s[lx.i])) {
				return t, perr(lx.line, `"%s=" has no value; write name=value with no spaces around "="`, a.Text)
			}
			v, err := lx.readValue()
			if err != nil {
				return t, err
			}
			a = Arg{Kind: ArgAssign, Text: a.Text, ValueKind: v.Kind, Value: v.Text,
				Raw: lx.s[from:lx.i], Line: a.Line, EndLine: v.EndLine}
		}
		t.kind = tokArg
		t.arg = a
	}
	return t, nil
}

// Render returns the directive as written, with its first n arguments
// (all of them when n < 0).
func (d *Directive) Render(n int) string {
	if n < 0 || n > len(d.Args) {
		n = len(d.Args)
	}
	s := d.Name
	for _, a := range d.Args[:n] {
		s += " " + a.Raw
	}
	return s
}

func (lx *lexer) parseBlock(depth, openLine int) ([]*Directive, error) {
	var out []*Directive
	for {
		t, err := lx.next()
		if err != nil {
			return nil, err
		}
		switch t.kind {
		case tokEOF:
			if depth > 0 {
				return nil, perr(lx.line, "unexpected end of file; the block opened at line %d is not closed", openLine)
			}
			return out, nil
		case tokClose:
			if depth == 0 {
				return nil, perr(t.line, `unexpected "}" with no block open`)
			}
			return out, nil
		case tokSemi:
			return nil, perr(t.line, `unexpected ";" with no directive before it`)
		case tokOpen:
			return nil, perr(t.line, `unexpected "{" with no directive before it`)
		}
		// tokArg: a directive name
		if t.arg.Kind != ArgWord {
			if t.arg.Kind == ArgAssign {
				return nil, perr(t.line, "expected a directive name, found %s", t.arg.Raw)
			}
			return nil, perr(t.line, "expected a directive name, found the string %s", t.arg.Raw)
		}
		d := &Directive{Name: t.arg.Text, Line: t.line}
		last := t.line
	args:
		for {
			a, err := lx.next()
			if err != nil {
				return nil, err
			}
			switch a.kind {
			case tokArg:
				d.Args = append(d.Args, a.arg)
				last = a.arg.EndLine
			case tokSemi:
				break args
			case tokOpen:
				d.HasBlock = true
				d.BlockLine = a.line
				if d.Children, err = lx.parseBlock(depth+1, a.line); err != nil {
					return nil, err
				}
				break args
			default: // "}" or end of file
				return nil, perr(last, `missing ";" after "%s"`, d.Render(-1))
			}
		}
		out = append(out, d)
	}
}

// ParseDirectives parses a whole file.
func ParseDirectives(text string) ([]*Directive, error) {
	lx := &lexer{s: text, line: 1}
	return lx.parseBlock(0, 0)
}
