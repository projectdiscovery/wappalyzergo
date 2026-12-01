package wappalyzer

import (
	"strings"
)

// checkCookies checks if the cookies for a target match the fingerprints
// and returns the matched IDs if any.
func (s *Wappalyze) checkCookies(cookies []string) []matchPartResult {
	// Normalize the cookies for further processing
	normalized := s.normalizeCookies(cookies)

	technologies := s.fingerprints.matchMapString(normalized, cookiesPart)
	return technologies
}

const keyValuePairLength = 2

// normalizeCookies normalizes the cookies and returns an
// easily parsed format that can be processed upon.
func (s *Wappalyze) normalizeCookies(cookies []string) map[string]string {
	normalized := make(map[string]string)

	for _, cookie := range cookies {
		for _, pair := range splitCookiePairs(cookie) {
			name, value, found := strings.Cut(pair, "=")
			if !found || name == "" {
				continue
			}
			normalized[strings.ToLower(name)] = strings.ToLower(value)
		}
	}
	return normalized
}

// splitCookiePairs splits a set-cookie header value into its name=value
// pairs. A space, comma or semicolon only separates cookies when what
// follows is a new cookie name (a token immediately followed by '='), so
// values containing those characters, such as "Expires=Wed, 21 Oct 2026
// 07:28:00 GMT", stay intact.
func splitCookiePairs(value string) []string {
	var pairs []string
	start := 0
	for i := 0; i < len(value); i++ {
		if value[i] != ' ' && value[i] != ',' && value[i] != ';' {
			continue
		}
		// the boundary starts a new cookie only when what follows is a
		// cookie name: a token of non-separator characters immediately
		// followed by '='
		j := i + 1
		for j < len(value) && (value[j] == ' ' || value[j] == ',' || value[j] == ';') {
			j++
		}
		tokenStart := j
		for j < len(value) && value[j] != ' ' && value[j] != ',' && value[j] != ';' && value[j] != '=' {
			j++
		}
		if j == tokenStart || j == len(value) || value[j] != '=' {
			continue
		}
		if pair := strings.Trim(value[start:i], " ,;"); pair != "" {
			pairs = append(pairs, pair)
		}
		start = i + 1
	}
	if pair := strings.Trim(value[start:], " ,;"); pair != "" {
		pairs = append(pairs, pair)
	}
	return pairs
}

// findSetCookie collects the raw set-cookie header values. Unlike other
// headers, set-cookie values must not be combined into one string, so they
// are taken from the original header list rather than the normalized map.
func (s *Wappalyze) findSetCookie(headers map[string][]string) []string {
	var values []string
	for header, value := range headers {
		if !strings.EqualFold(header, "set-cookie") {
			continue
		}
		values = append(values, value...)
	}
	return values
}
