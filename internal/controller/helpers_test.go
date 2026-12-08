package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNormalizeRepoName(t *testing.T) {

	cases := map[string]string{
		"":             "",
		"repo":         "repo",
		"owner/repo":   "repo",
		"a/b/repo":     "repo",
		"owner/":       "",
		"/repo":        "repo",
		" owner/repo ": "repo ",
	}

	for in, want := range cases {
		assert.Equal(t, want, normalizeRepoName(in), "input %q", in)
	}
}

func TestSplitOwner(t *testing.T) {

	cases := []struct{ in, ns, name string }{
		{"", "", ""},
		{"noslash", "", ""},
		{"ns/name", "ns", "name"},
		{"ns/a/b", "ns", "a/b"},
		{"/name", "", "name"},
		{"ns/", "ns", ""},
	}

	for _, c := range cases {
		ns, name := splitOwner(c.in)
		assert.Equal(t, c.ns, ns, "input %q", c.in)
		assert.Equal(t, c.name, name, "input %q", c.in)
	}
}

func TestDataHashes(t *testing.T) {

	// 키 순서와 무관하게, 키로 정렬한 "키\x00값\x00" 을 이어 붙여 해시한다.
	expected := sha256.Sum256([]byte("a" + "\x00" + "1" + "\x00" + "b" + "\x00" + "2" + "\x00"))
	assert.Equal(t, hex.EncodeToString(expected[:]), sha256OfMap(map[string]string{"b": "2", "a": "1"}))
	assert.Equal(t, hex.EncodeToString(expected[:]), sha256OfMap(map[string][]byte{"b": []byte("2"), "a": []byte("1")}), "ConfigMap and Secret data hash the same bytes")

	assert.Empty(t, sha256OfMap[string](nil))
	assert.Empty(t, sha256OfMap(map[string][]byte{}))

	short := sha256.Sum256([]byte("values"))
	assert.Equal(t, hex.EncodeToString(short[:])[:8], shortSHA([]byte("values")))
}
