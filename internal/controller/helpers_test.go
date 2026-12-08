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

	// 키 순서와 무관하게, 키로 정렬한 키와 값을 각각 길이(uvarint)를 앞에 붙여 이어 붙여 해시한다.
	expected := sha256.Sum256([]byte("\x01a\x011\x01b\x012"))
	assert.Equal(t, hex.EncodeToString(expected[:]), sha256OfMap(map[string]string{"b": "2", "a": "1"}))
	assert.Equal(t, hex.EncodeToString(expected[:]), sha256OfMap(map[string][]byte{"b": []byte("2"), "a": []byte("1")}),
		"ConfigMap and Secret data hash the same bytes")

	// 값에는 NUL 이 들어갈 수 있다(Secret 의 바이트, YAML 의 NUL 이스케이프). 구분자만으로 이으면 두 map 이 같은 입력이 된다.
	assert.NotEqual(t, sha256OfMap(map[string]string{"a": "x", "b": "y"}),
		sha256OfMap(map[string]string{"a": "x\x00b\x00y"}))
	assert.NotEqual(t, sha256OfMap(map[string]string{"ab": ""}), sha256OfMap(map[string]string{"a": "b"}))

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
