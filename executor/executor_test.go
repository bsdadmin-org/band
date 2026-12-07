package executor

import (
	"reflect"
	"testing"
	"time"
)

func TestBuildArgsCannotBeSplitByValues(t *testing.T) {
	vars := map[string]string{
		"ip":       "192.0.2.10",
		"username": "evil --flag /etc/passwd",
	}
	got := buildArgs("/usr/local/libexec/band/notify-peer {ip} user={username}", vars)
	want := []string{"/usr/local/libexec/band/notify-peer", "192.0.2.10", "user=evil --flag /etc/passwd"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestExpandIsSinglePass(t *testing.T) {
	vars := map[string]string{"username": "{ip}", "ip": "192.0.2.10"}
	if got := expand("u={username} ip={ip} x={unknown}", vars); got != "u={ip} ip=192.0.2.10 x={unknown}" {
		t.Errorf("got %q", got)
	}
}

func TestFormatDuration(t *testing.T) {
	cases := map[time.Duration]string{
		90 * time.Second: "90s",
		5 * time.Minute:  "5m",
		12 * time.Hour:   "12h",
		72 * time.Hour:   "3d",
		25 * time.Hour:   "25h",
		61 * time.Minute: "61m",
	}
	for d, want := range cases {
		if got := formatDuration(d); got != want {
			t.Errorf("formatDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestHeaderSafe(t *testing.T) {
	if got := headerSafe("alert\r\nBcc: victim@example.com"); got != "alert Bcc: victim@example.com" {
		t.Errorf("got %q", got)
	}
}
