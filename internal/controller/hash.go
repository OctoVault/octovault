package controller

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"slices"
)

func shortSHA(b []byte) string {

	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:])[:8]
}

// sha256OfMap data 의 해시. 키로 정렬해 키와 값을 차례로, 각각 길이(uvarint)를 앞에 붙여 이어 붙인 것을 계산한다.
// 비었으면 "". ConfigMap(string)과 Secret([]byte) 값은 같은 바이트면 같은 해시가 된다.
//
// 구분자(NUL)만으로 잇지 않는다. 값에는 NUL 이 들어갈 수 있어(Secret 의 바이트, YAML 의 이스케이프) 서로 다른
// data 가 같은 입력이 된다. 길이를 앞에 붙이면 입력이 data 하나로만 읽힌다.
func sha256OfMap[V ~string | ~[]byte](m map[string]V) string {
	if len(m) == 0 {

		return ""
	}

	h := sha256.New()
	writeField := func(b []byte) {

		h.Write(binary.AppendUvarint(nil, uint64(len(b))))
		h.Write(b)
	}

	for _, k := range slices.Sorted(maps.Keys(m)) {

		writeField([]byte(k))
		writeField([]byte(m[k]))
	}

	return hex.EncodeToString(h.Sum(nil))
}
