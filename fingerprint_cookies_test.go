package wappalyzer

import (
	"strings"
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

func TestSetCookieParsingEndsPairAtSemicolon(t *testing.T) {
	wappalyzer := &Wappalyze{}

	normalized := wappalyzer.normalizeCookies([]string{
		"trbo_session=123; Secure; HttpOnly",
		"a=1; Secure, b=2",
		`quoted="x; y=1"; HttpOnly`,
	})
	require.Equal(t, map[string]string{
		"trbo_session": "123",
		"a":            "1",
		"b":            "2",
		"quoted":       `"x; y=1"`,
	}, normalized)
}

func TestSetCookieParsingLongSeparatorRuns(t *testing.T) {
	pairs := splitCookiePairs("a=1" + strings.Repeat(" ", 100000) + strings.Repeat(",", 100000) + "b=2")
	require.Equal(t, []string{"a=1", "b=2"}, pairs)
}

func TestSetCookieDetectsWithBareAttributes(t *testing.T) {
	wappalyzer, err := New()
	require.Nil(t, err, "could not create wappalyzer")

	matches := wappalyzer.Fingerprint(map[string][]string{
		"Set-Cookie": {"trbo_session=123; Secure; HttpOnly"},
	}, []byte(""))
	require.Contains(t, matches, "Trbo")
}

func TestSetCookieParsingIsCaseInsensitiveOnTheHeaderName(t *testing.T) {
	wappalyzer := &Wappalyze{}

	cookies := wappalyzer.findSetCookie(map[string][]string{
		"set-cookie": {"_uetsid=ABCDEF"},
	})

	normalized := wappalyzer.normalizeCookies(cookies)
	require.Equal(t, map[string]string{"_uetsid": "abcdef"}, normalized)
}
