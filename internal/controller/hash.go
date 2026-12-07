package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
)

func shortSHA(b []byte) string {

	h := sha256.New()
	h.Write(b)

	return hex.EncodeToString(h.Sum(nil))[:8]
}

func sha256OfStringMap(m map[string]string) string {
	if len(m) == 0 {

		return ""
	}

	keys := make([]string, 0, len(m))
	for k := range m {

		keys = append(keys, k)
	}

	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {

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

	keys := make([]string, 0, len(m))
	for k := range m {

		keys = append(keys, k)
	}

	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {

		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write(m[k])
		h.Write([]byte{0})
	}

	return hex.EncodeToString(h.Sum(nil))
}
