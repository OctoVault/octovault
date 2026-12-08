package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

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

// assertRequeueAfter 다음 reconcile 까지의 시간이 want 에 jitter(PollJitterFactor)만 더해졌는지 본다.
func assertRequeueAfter(t *testing.T, want, got time.Duration, msgAndArgs ...any) {
	t.Helper()

	assert.GreaterOrEqual(t, got, want, msgAndArgs...)
	assert.LessOrEqual(t, got, want+time.Duration(float64(want)*PollJitterFactor), msgAndArgs...)
}
