package wappalyzer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSplitParts(t *testing.T) {
	tests := []struct {
		input    string
		expected []int
	}{
		{"1.2.3", []int{1, 2, 3}},
		{"10.0.1", []int{10, 0, 1}},
		{"3", []int{3}},
		{"", []int{}},
		{"abc", []int{0}},
		{"1.2.beta", []int{1, 2, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			require.Equal(t, tt.expected, splitParts(tt.input))
		})
	}
}

func TestVersionLess(t *testing.T) {
	tests := []struct {
		a, b     string
		expected bool
	}{
		{"1.0.0", "2.0.0", true},
		{"2.0.0", "1.0.0", false},
		{"1.0.0", "1.0.0", false},
		{"1.0.0", "1.0.1", true},
		{"3", "3.6.0", true},
		{"3.6.0", "3", false},
		{"1.2", "1.10", true},
	}
	for _, tt := range tests {
		t.Run(tt.a+"_vs_"+tt.b, func(t *testing.T) {
			require.Equal(t, tt.expected, versionLess(tt.a, tt.b))
		})
	}
}

func TestIsMoreSpecific(t *testing.T) {
	tests := []struct {
		name     string
		a, b     string
		expected bool
	}{
		{"more segments wins", "3.6.0", "3", true},
		{"fewer segments loses", "3", "3.6.0", false},
		{"same segments higher wins", "3.6.0", "3.5.0", true},
		{"same segments lower loses", "3.5.0", "3.6.0", false},
		{"equal versions", "1.2.3", "1.2.3", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expected, isMoreSpecific(tt.a, tt.b))
		})
	}
}

func TestVersionSelectionInFingerprinting(t *testing.T) {
	wappalyzer, err := New()
	require.NoError(t, err)

	t.Run("deterministic header version", func(t *testing.T) {
		var results []map[string]struct{}
		for i := 0; i < 20; i++ {
			matches := wappalyzer.Fingerprint(map[string][]string{
				"Server": {"Apache/2.4.29"},
			}, []byte(""))
			results = append(results, matches)
		}
		for i := 1; i < len(results); i++ {
			require.Equal(t, results[0], results[i], "fingerprinting should be deterministic across runs")
		}
	})
}

func TestTernaryVersionEmptyOptionalGroup(t *testing.T) {
	p, err := ParsePattern(`^(next)?.*$\;version:\1?next:`)
	require.NoError(t, err)

	matched, version := p.Evaluate("production")
	require.True(t, matched)
	require.Equal(t, "", version)

	matched, version = p.Evaluate("next")
	require.True(t, matched)
	require.Equal(t, "next", version)
}

func TestTernaryVersionBothBranches(t *testing.T) {
	p, err := ParsePattern(`foo(bar)?$\;version:\1?ent:com`)
	require.NoError(t, err)

	matched, version := p.Evaluate("foo")
	require.True(t, matched)
	require.Equal(t, "com", version)

	matched, version = p.Evaluate("foobar")
	require.True(t, matched)
	require.Equal(t, "ent", version)
}

// A version expression that names a group the pattern does not have used to be
// reported as written: the embedded data has two of them, and the Magento
// scriptSrc fingerprint answered "Magento:\1" for any page with that path.
func TestExtractVersionReportsNoVersionForAMissingGroup(t *testing.T) {
	p, err := ParsePattern(`skin/frontend/\;version:\1`)
	require.NoError(t, err)
	matched, version := p.Evaluate("/skin/frontend/base/default/js/ie6.js")
	require.True(t, matched, "the fingerprint still matches")
	require.Equal(t, "", version, "a placeholder is not a version")
}

// The placeholders are substituted in one pass, so \1 cannot rewrite the start
// of \10 and report the first group followed by a zero.
func TestExtractVersionSubstitutesTenGroupsInOnePass(t *testing.T) {
	p, err := ParsePattern(`(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\;version:\10.\1`)
	require.NoError(t, err)
	matched, version := p.Evaluate("abcdefghij")
	require.True(t, matched)
	require.Equal(t, "j.a", version, "the tenth group and the first, not 0 and a")
}

// A ternary picks its branch from whether the group took part, and the branch
// it picks still has its own placeholders substituted.
func TestExtractVersionTernaryReadsTheSubmatches(t *testing.T) {
	p, err := ParsePattern(`ver-([0-9.]+)(-beta([0-9]+))?\;version:\2?beta \3:\1`)
	require.NoError(t, err)

	matched, version := p.Evaluate("ver-2.1-beta7")
	require.True(t, matched)
	require.Equal(t, "beta 7", version, "a participating group takes the true branch")

	matched, version = p.Evaluate("ver-2.1")
	require.True(t, matched)
	require.Equal(t, "2.1", version, "a group that did not take part takes the else branch")
}

// The end-to-end shape of the same defect: no detected technology may carry a
// placeholder in its version, because callers parse and print that string.
func TestFingerprintNeverReportsAPlaceholderVersion(t *testing.T) {
	w, err := New()
	require.NoError(t, err)

	bodies := [][]byte{
		[]byte(`<html><head><script src="/skin/frontend/base/default/js/ie6.js"></script></head></html>`),
		[]byte(`<html><head><script src="/jcomponent.js"></script></head></html>`),
	}
	for _, body := range bodies {
		for tech := range w.Fingerprint(map[string][]string{"Content-Type": {"text/html"}}, body) {
			require.NotContains(t, tech, `\`, "a detected technology carries a version placeholder")
		}
	}
}
