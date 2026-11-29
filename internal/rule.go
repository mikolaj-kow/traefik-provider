package internal

import (
	"fmt"
	"strings"
)

// ruleToken carries positions so the parser can require a matcher name to be
// immediately followed by '(' -- whitespace there is a different expression.
type ruleToken struct {
	kind  string
	text  string
	start int
	end   int
}

func isRuleLetter(ch byte) bool {
	return ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z'
}

func isDoubleOp(rule string, i int, second byte) bool {
	return i+1 < len(rule) && rule[i+1] == second
}

func lexBacktick(rule string, start int) (string, int, error) {
	i := start + 1
	for i < len(rule) && rule[i] != '`' {
		i++
	}
	if i >= len(rule) {
		return "", 0, fmt.Errorf("unterminated backtick string at %d", start)
	}

	return rule[start+1 : i], i + 1, nil
}

func isRuleSpace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'
}

func singleCharKind(ch byte) (string, bool) {
	switch ch {
	case '!':
		return "not", true
	case '(':
		return "lparen", true
	case ')':
		return "rparen", true
	case ',':
		return "comma", true
	default:
		return "", false
	}
}

// tokenizeRule accepts only the v3 subset understood by this plugin. Quotes,
// escapes and any punctuation outside operators, parentheses and commas are
// rejected instead of being interpreted.
func tokenizeRule(rule string) ([]ruleToken, error) {
	var tokens []ruleToken

	for i := 0; i < len(rule); {
		ch := rule[i]
		switch {
		case isRuleSpace(ch):
			i++
		case ch == '`':
			text, next, err := lexBacktick(rule, i)
			if err != nil {
				return nil, err
			}

			tokens = append(tokens, ruleToken{kind: "string", text: text, start: i, end: next})
			i = next
		case isRuleLetter(ch):
			start := i
			for i < len(rule) && isRuleLetter(rule[i]) {
				i++
			}

			tokens = append(
				tokens,
				ruleToken{kind: "ident", text: rule[start:i], start: start, end: i},
			)
		case ch == '&' && isDoubleOp(rule, i, '&'):
			tokens = append(tokens, ruleToken{kind: "and", start: i, end: i + 2})
			i += 2
		case ch == '|' && isDoubleOp(rule, i, '|'):
			tokens = append(tokens, ruleToken{kind: "or", start: i, end: i + 2})
			i += 2
		default:
			kind, ok := singleCharKind(ch)
			if !ok {
				return nil, fmt.Errorf("unexpected character %q at %d", ch, i)
			}

			tokens = append(tokens, ruleToken{kind: kind, start: i, end: i + 1})
			i++
		}
	}

	return tokens, nil
}

func knownMatcher(name string) bool {
	switch name {
	case "Host", "HostRegexp", "Path", "PathPrefix", "PathRegexp", "Method",
		"Header", "HeaderRegexp", "Query", "ClientIP":
		return true
	default:
		return false
	}
}

type ruleParser struct {
	tokens     []ruleToken
	pos        int
	branches   []bool
	hosts      []string
	hostRegexp []string
}

func (p *ruleParser) peek() ruleToken {
	if p.pos >= len(p.tokens) {
		return ruleToken{kind: "eof"}
	}

	return p.tokens[p.pos]
}

func (p *ruleParser) take(kind string) (ruleToken, error) {
	tok := p.peek()
	if tok.kind != kind {
		return ruleToken{}, fmt.Errorf("expected %s at %d", kind, tok.start)
	}
	p.pos++

	return tok, nil
}

func (p *ruleParser) parseOr() (bool, error) {
	first, err := p.parseAnd()
	if err != nil {
		return false, err
	}
	p.branches = append(p.branches, first)

	for p.peek().kind == "or" {
		p.pos++
		next, err := p.parseAnd()
		if err != nil {
			return false, err
		}
		p.branches = append(p.branches, next)
	}

	return first, nil
}

func (p *ruleParser) parseAnd() (bool, error) {
	host, err := p.parseUnary()
	if err != nil {
		return false, err
	}

	for p.peek().kind == "and" {
		p.pos++
		next, err := p.parseUnary()
		if err != nil {
			return false, err
		}
		host = host || next
	}

	return host, nil
}

func (p *ruleParser) parseUnary() (bool, error) {
	tok := p.peek()
	switch tok.kind {
	case "not":
		p.pos++

		_, err := p.parseUnary()

		return false, err
	case "lparen":
		p.pos++

		host, err := p.parseOr()
		if err != nil {
			return false, err
		}
		if _, err = p.take("rparen"); err != nil {
			return false, err
		}

		return host, nil
	case "ident":
		return p.parseMatcher()
	default:
		return false, fmt.Errorf("expected matcher, '!' or '(' at %d", tok.start)
	}
}

func (p *ruleParser) parseMatcher() (bool, error) {
	name := p.tokens[p.pos]
	p.pos++

	open := p.peek()
	if open.kind != "lparen" || open.start != name.end {
		return false, fmt.Errorf("matcher %q must be followed directly by '('", name.text)
	}
	if !knownMatcher(name.text) {
		return false, fmt.Errorf("unsupported matcher %q", name.text)
	}
	p.pos++

	var args []string
	if p.peek().kind != "rparen" {
		for {
			arg, err := p.take("string")
			if err != nil {
				return false, fmt.Errorf("matcher %q only accepts backtick strings", name.text)
			}
			args = append(args, arg.text)

			if p.peek().kind != "comma" {
				break
			}
			p.pos++
		}
	}
	if _, err := p.take("rparen"); err != nil {
		return false, err
	}
	if len(args) == 0 {
		return false, fmt.Errorf("matcher %q needs arguments", name.text)
	}

	switch name.text {
	case "Host":
		p.hosts = append(p.hosts, args...)
	case "HostRegexp":
		p.hostRegexp = append(p.hostRegexp, args...)
	}

	return name.text == "Host" || name.text == "HostRegexp", nil
}

// checkRule parses the whole rule and applies the host conditions. Anything
// the tokenizer does not understand is an error, so the caller can fail closed.
func checkRule(rule string, pol *Policy) error {
	tokens, err := tokenizeRule(rule)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		return fmt.Errorf("empty rule")
	}

	parser := &ruleParser{tokens: tokens}
	if _, err = parser.parseOr(); err != nil {
		return err
	}
	if parser.pos != len(tokens) {
		return fmt.Errorf("unexpected token %q at %d", parser.peek().text, parser.peek().start)
	}

	if pol == nil || pol.mode() == policyOff {
		return nil
	}

	if pol.hostRequired() {
		for i, hasHost := range parser.branches {
			if !hasHost {
				return fmt.Errorf("|| branch %d has no positive Host or HostRegexp", i+1)
			}
		}
	}

	for _, host := range parser.hosts {
		if !hostAllowed(pol.AllowedHosts, host) {
			return fmt.Errorf("host %q is not allowed", host)
		}
	}

	for _, pattern := range parser.hostRegexp {
		allowed := false
		for _, candidate := range pol.AllowedHostRegexp {
			if pattern == candidate {
				allowed = true

				break
			}
		}
		if !allowed {
			return fmt.Errorf("HostRegexp %q is not allowed", pattern)
		}
	}

	return nil
}

func hostAllowed(allowed []string, host string) bool {
	for _, entry := range allowed {
		if strings.HasPrefix(entry, "*.") {
			if strings.HasSuffix(strings.ToLower(host), "."+strings.ToLower(entry[2:])) {
				return true
			}

			continue
		}
		if strings.EqualFold(entry, host) {
			return true
		}
	}

	return false
}
