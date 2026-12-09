package strutil

import (
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

func TestTruncate(t *testing.T) {

	cases := []struct {
		s, suffix string
		limit     int
		want      string
	}{
		{"short", "...", 10, "short"},
		{"exactly10!", "...", 10, "exactly10!"},
		{"this is too long", "...", 10, "this is..."},
		{"가나다라마바사아자차카", "…", 5, "가나다라…"},
		{"abcdef", " ... (truncated)", 3, " .."},
		{"abcdef", "...", 0, ""},
		{"abcdef", "...", -1, ""},
	}
	for _, tc := range cases {
		got := Truncate(tc.s, tc.limit, tc.suffix)
		assert.Equal(t, tc.want, got, tc.s)
		assert.LessOrEqual(t, utf8.RuneCountInString(got), max(tc.limit, 0), tc.s)
	}
}
