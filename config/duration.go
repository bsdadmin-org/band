package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// durationForms is shown in every duration error.
const durationForms = "use a whole number of seconds or a number followed by s, m, h or d, e.g. 90, 90s, 5m, 12h, 7d"

// ParseDuration parses a human-readable duration such as "90", "90s", "5m",
// "12h" or "7d". A bare number is taken as seconds.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty duration; %s", durationForms)
	}

	unit := time.Second
	num := s

	switch s[len(s)-1] {
	case 's':
		num = s[:len(s)-1]
	case 'm':
		unit, num = time.Minute, s[:len(s)-1]
	case 'h':
		unit, num = time.Hour, s[:len(s)-1]
	case 'd':
		unit, num = 24*time.Hour, s[:len(s)-1]
	}

	if strings.HasPrefix(num, "-") && isDigits(num[1:]) {
		return 0, fmt.Errorf("invalid duration %q: it must be greater than zero; %s", s, durationForms)
	}
	n, err := strconv.Atoi(num)
	if err != nil || !isDigits(num) || len(num) > 12 {
		return 0, fmt.Errorf("invalid duration %q; %s", s, durationForms)
	}
	if n <= 0 {
		return 0, fmt.Errorf("invalid duration %q: it must be greater than zero; %s", s, durationForms)
	}

	return time.Duration(n) * unit, nil
}
