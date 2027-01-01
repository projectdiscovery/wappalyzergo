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

func TestScriptAndMetaRequireTargetAttributes(t *testing.T) {
	w, err := New()
	require.NoError(t, err)

	// Real shipped SkipRegex meta rule ("Base": base-theme-name) must not match
	// when content is absent.
	matches := w.Fingerprint(map[string][]string{}, []byte(`<html><head><meta name="base-theme-name" data-x="1"></head></html>`))
	require.NotContains(t, matches, "Base")

	// Empty content attribute still satisfies presence.
	matches = w.Fingerprint(map[string][]string{}, []byte(`<html><head><meta name="base-theme-name" content=""></head></html>`))
	require.Contains(t, matches, "Base")

	custom := &Wappalyze{
		fingerprints: &CompiledFingerprints{
			Apps: map[string]*CompiledFingerprint{
				"AlwaysScript": {
					scriptSrc: []*ParsedPattern{{SkipRegex: true, Confidence: 100}},
				},
				"AlwaysMeta": {
					meta: map[string][]*ParsedPattern{
						"generator": {{SkipRegex: true, Confidence: 100}},
						"":          {{SkipRegex: true, Confidence: 100}},
					},
				},
			},
		},
	}
	custom.fingerprints.buildLiteralIndexes()

	doc := []byte(`<script type="module">console.log(1)</script><script nonce="abc"></script><script src=""></script><meta charset="utf-8" http-equiv="x"><meta name="generator" data-x="1">`)
	require.Empty(t, custom.Fingerprint(map[string][]string{}, doc))

	withSrc := []byte(`<script src="https://cdn.example/app.js"></script>`)
	require.Contains(t, custom.Fingerprint(map[string][]string{}, withSrc), "AlwaysScript")
}
