package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
)

func shortSHA(b []byte) string {

	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:])[:8]
}

// sha256OfMap data 의 해시. 키로 정렬한 "키\x00값\x00" 을 이어 붙여 계산한다. 비었으면 "".
// ConfigMap(string)과 Secret([]byte) 값은 같은 바이트면 같은 해시가 된다.
func sha256OfMap[V ~string | ~[]byte](m map[string]V) string {
	if len(m) == 0 {

		return ""
	}

	h := sha256.New()
	for _, k := range slices.Sorted(maps.Keys(m)) {

		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(m[k]))
		h.Write([]byte{0})
	}

	return hex.EncodeToString(h.Sum(nil))
}
