package wappalyzer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetTitleFirstHTMLTitleWins(t *testing.T) {
	w, err := New()
	require.NoError(t, err)

	tests := map[string]struct{ body, want string }{
		"svg title in body after page title": {`<html><head><title>Page</title></head><body><svg><title>icon</title></svg></body></html>`, "Page"},
		"second title element ignored":       {`<title>first</title><title>second</title>`, "first"},
		"svg title before page title":        {`<svg><title>icon</title></svg><title>real</title>`, "real"},
		"whitespace collapsed":               {"<title>\n  a\n   b\t&amp; c \n</title>", "a b & c"},
		"plain":                              {`<title>Hello</title>`, "Hello"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, w.getTitle([]byte(tc.body)))
		})
	}
}

// FingerprintWithTitle must find the same technologies as Fingerprint. Only
// the title is limited to HTML responses.
func TestFingerprintWithTitleMatchesFingerprintForOtherContentTypes(t *testing.T) {
	w, err := New()
	require.NoError(t, err)

	body := []byte(`<html><head><title>Hi</title><meta name="generator" content="WordPress 6.2"></head></html>`)
	for _, ct := range []string{"application/xhtml+xml", ""} {
		headers := map[string][]string{}
		if ct != "" {
			headers["Content-Type"] = []string{ct}
		}
		got, title := w.FingerprintWithTitle(headers, body)
		require.Equal(t, w.Fingerprint(headers, body), got, "content type %q", ct)
		require.Empty(t, title)
	}
}
