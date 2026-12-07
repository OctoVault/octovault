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

func sha256OfStringMap(m map[string]string) string {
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

func sha256OfBytesMap(m map[string][]byte) string {
	if len(m) == 0 {

		return ""
	}

	h := sha256.New()
	for _, k := range slices.Sorted(maps.Keys(m)) {

		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write(m[k])
		h.Write([]byte{0})
	}

	return hex.EncodeToString(h.Sum(nil))
}
