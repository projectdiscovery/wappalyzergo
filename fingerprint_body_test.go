package wappalyzer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMetaTagPropertyAttribute(t *testing.T) {
	wappalyzer, err := New()
	require.Nil(t, err, "could not create wappalyzer")

	// open graph metadata uses the property attribute, not name
	matches := wappalyzer.Fingerprint(map[string][]string{}, []byte(`<html>
<head>
<meta property="og:site_name" content="GitLab">
</head>
</html>`))
	require.Contains(t, matches, "GitLab", "meta property attribute must be matched like name")
}

func TestMetaTagNameWinsOverProperty(t *testing.T) {
	wappalyzer, err := New()
	require.Nil(t, err, "could not create wappalyzer")

	// when both attributes are present, name stays the key
	matches := wappalyzer.Fingerprint(map[string][]string{}, []byte(`<html>
<head>
<meta name="generator" property="og:site_name" content="mura cms 1">
</head>
</html>`))
	require.Contains(t, matches, "Mura CMS:1", "name attribute must win over property")
}
