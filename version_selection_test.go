package wappalyzer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// SetIfNotExists kept the first non-empty version and ignored every later one,
// so a technology named with its major release in a header and its full version
// in the page title reported the major release: headers are checked before the
// body.
func TestUniqueFingerprintsKeepsTheMoreSpecificVersion(t *testing.T) {
	for _, order := range [][2]string{{"6", "6.4.1"}, {"6.4.1", "6"}} {
		u := NewUniqueFingerprints()
		u.SetIfNotExists("Shopware", order[0], 100)
		u.SetIfNotExists("Shopware", order[1], 100)

		values := u.GetValues()
		require.Contains(t, values, "Shopware:6.4.1", "the fuller version is reported whatever order it arrives in")
		require.NotContains(t, values, "Shopware:6", "the coarser version is not reported")
	}
}

// The confidence still accumulates across parts, and an empty version from a
// later part does not erase the one already known.
func TestUniqueFingerprintsAccumulatesConfidenceWithoutLosingTheVersion(t *testing.T) {
	u := NewUniqueFingerprints()
	u.SetIfNotExists("Shopware", "6.4.1", 60)
	u.SetIfNotExists("Shopware", "", 60)

	values := u.GetValues()
	require.Contains(t, values, "Shopware:6.4.1")
}

// The end-to-end shape: a Shopware page whose title carries 6.4.1 and whose
// header carries the major release answered "Shopware:6" before this change.
func TestFingerprintReportsTheVersionFromTheWholeResponse(t *testing.T) {
	w, err := New()
	require.NoError(t, err)

	headers := map[string][]string{
		"Sw-Context-Token": {"0123456789abcdef0123456789abcdef"},
		"Content-Type":     {"text/html"},
	}
	body := []byte(`<html><head><title>shopware 6.4.1 shop</title></head></html>`)

	values := w.Fingerprint(headers, body)
	require.Contains(t, values, "Shopware:6.4.1", "the title's version is the one reported")
	require.NotContains(t, values, "Shopware:6", "the header's coarser version does not win")
}
