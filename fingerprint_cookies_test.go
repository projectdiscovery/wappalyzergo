package wappalyzer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSetCookieParsingKeepsPairsIntact(t *testing.T) {
	wappalyzer := &Wappalyze{}

	cookies := wappalyzer.findSetCookie(map[string][]string{
		"Set-Cookie": {
			"session=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/",
			"pref=dark mode; Path=/",
		},
	})

	normalized := wappalyzer.normalizeCookies(cookies)
	require.Equal(t, "abc", normalized["session"])
	require.Equal(t, "dark mode", normalized["pref"], "cookie value with a space must not be truncated")
}

func TestSetCookieParsingIsCaseInsensitiveOnTheHeaderName(t *testing.T) {
	wappalyzer := &Wappalyze{}

	cookies := wappalyzer.findSetCookie(map[string][]string{
		"set-cookie": {"_uetsid=ABCDEF"},
	})

	normalized := wappalyzer.normalizeCookies(cookies)
	require.Equal(t, map[string]string{"_uetsid": "abcdef"}, normalized)
}
