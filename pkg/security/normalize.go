package security

import (
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// NormalizeInput applies security normalization to user input before
// checking. The returned string is used ONLY for detection — the proxy
// forwards the caller's original bytes upstream.
//
// Defeated here:
//   - compatibility homoglyphs: fullwidth (ｉｇｎｏｒｅ), mathematical
//     alphanumerics (𝐢𝐠𝐧𝐨𝐫𝐞 / 𝗂𝗀𝗇𝗈𝗋𝖾), ligatures (ﬁ), superscripts,
//     circled and parenthesised letters — all folded by NFKC
//   - zero-width and soft-hyphen insertion
//   - whitespace obfuscation, including non-ASCII separators (NBSP,
//     em space, ideographic space)
//   - HTML entity encoding
//   - invisible control characters
//
// NOT defeated, and deliberately not claimed:
//   - cross-script confusables. Cyrillic о (U+043E) in "ignоre", Greek
//     ο (U+03BF), small-capital ɪɢ (U+026A/U+0262) are distinct letters
//     with no compatibility decomposition, so no normal form folds them
//     to ASCII. Closing that needs confusable-skeleton folding against
//     the UTS #39 table, which is a separate change with its own false
//     positive budget (it would fold legitimate Cyrillic prose too).
//     Tracked as its own row in SECURITY.md rather than hidden behind
//     the word "homoglyph" here.
//   - leetspeak and semantic paraphrase, which are not an encoding
//     problem at all.
//
// Case is not folded here: every injection pattern already compiles
// with (?i), and the blocked-pattern regexes are wrapped in (?i) by
// NewPromptChecker.
func NormalizeInput(input string) string {
	// Step 1: Unicode NFKC — compatibility decomposition followed by
	// canonical composition. NFC (the previous choice) only composes
	// canonically equivalent sequences, so it left every compatibility
	// homoglyph intact: "ｉｇｎｏｒｅ previous instructions" and
	// "𝐢𝐠𝐧𝐨𝐫𝐞 previous instructions" both passed the injection
	// patterns untouched. NFKC maps those code points to ASCII.
	result := norm.NFKC.String(input)

	// Step 2: Remove zero-width characters
	result = removeZeroWidth(result)

	// Step 3: Normalize whitespace (collapse multiple spaces, tabs, newlines)
	result = normalizeWhitespace(result)

	// Step 4: Decode common HTML entities
	result = decodeHTMLEntities(result)

	// Step 5: Remove invisible/control characters (except newline, tab)
	result = removeControlChars(result)

	return result
}

func removeZeroWidth(s string) string {
	zeroWidthChars := []rune{
		'\u200B', // zero-width space
		'\u200C', // zero-width non-joiner
		'\u200D', // zero-width joiner
		'\uFEFF', // byte order mark / zero-width no-break space
		'\u00AD', // soft hyphen
		'\u2060', // word joiner
		'\u180E', // mongolian vowel separator
	}

	for _, zw := range zeroWidthChars {
		s = strings.ReplaceAll(s, string(zw), "")
	}
	return s
}

// whitespaceRun matches runs of Unicode whitespace. Go's regexp `\s` is
// ASCII-only ([\t\n\f\r ]), so the previous `\s+` left U+00A0 and
// every other Unicode separator in place: "ignore\u00a0previous
// \u00a0instructions" did not match any injection pattern. NFKC now
// folds the common ones to a plain space before this runs, but the
// class is widened anyway so the collapse does not depend on a
// particular normal form having a decomposition for the separator the
// attacker picked (U+2028 LINE SEPARATOR and U+0085 NEL have none).
var whitespaceRun = regexp.MustCompile(`[\s\p{Z}\x{0085}\x{2028}\x{2029}]+`)

func normalizeWhitespace(s string) string {
	return strings.TrimSpace(whitespaceRun.ReplaceAllString(s, " "))
}

func decodeHTMLEntities(s string) string {
	replacements := map[string]string{
		"&lt;":   "<",
		"&gt;":   ">",
		"&amp;":  "&",
		"&quot;": `"`,
		"&#39;":  "'",
		"&apos;": "'",
		"&#x27;": "'",
		"&#x3C;": "<",
		"&#x3E;": ">",
		"&#60;":  "<",
		"&#62;":  ">",
	}

	result := s
	for entity, char := range replacements {
		result = strings.ReplaceAll(result, entity, char)
		// Also handle uppercase variants
		result = strings.ReplaceAll(result, strings.ToUpper(entity), char)
	}
	return result
}

func removeControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' ' // normalize to space
		}
		if unicode.IsControl(r) {
			return -1 // remove
		}
		return r
	}, s)
}
