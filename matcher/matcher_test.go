package matcher

import (
	"regexp"
	"testing"
)

// Real Postfix log lines, with documentation-range addresses.
const (
	saslLine   = `Nov  2 08:15:01 mail postfix/smtpd[4242]: warning: unknown[192.0.2.10]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=admin7`
	rejectLine = `Nov  2 08:16:12 mail postfix/smtpd[4243]: NOQUEUE: reject: RCPT from unknown[2001:db8::5]: 554 5.7.1 <x@example.com>: Relay access denied; from=<a@b.c> to=<x@example.com> proto=ESMTP helo=<h>`
)

func TestPatternAndCaptureGroups(t *testing.T) {
	f := Filter{
		Name:    "smtp-sasl-bad-user",
		Pattern: regexp.MustCompile(`SASL \w+ authentication failed.*sasl_username=(?P<username>(?:root|admin\d*))$`),
		Capture: regexp.MustCompile(`\[(?P<ip>[0-9A-Fa-f:.]+)\]: SASL`),
	}

	caps, ok := Test(f, saslLine)
	if !ok {
		t.Fatal("expected match")
	}
	if caps["ip"] != "192.0.2.10" || caps["username"] != "admin7" {
		t.Errorf("unexpected captures: %v", caps)
	}

	if _, ok := Test(f, rejectLine); ok {
		t.Error("reject line should not match SASL filter")
	}
}

func TestIPv6Capture(t *testing.T) {
	f := Filter{
		Name:    "smtp-reject",
		Pattern: regexp.MustCompile(`NOQUEUE: reject:`),
		Capture: regexp.MustCompile(`reject: \w+ from [^\[]*\[(?P<ip>[0-9A-Fa-f:.]+)\]`),
	}
	caps, ok := Test(f, rejectLine)
	if !ok || caps["ip"] != "2001:db8::5" {
		t.Errorf("got %v, %v", caps, ok)
	}
}
