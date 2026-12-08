package github

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/octovault/octovault/internal/lru"
)

// DefaultCacheEntries ETag/자격증명 검증 캐시의 기본 크기.
const DefaultCacheEntries = lru.DefaultEntries

// tokenFingerprint 토큰의 비가역 지문. 캐시 키, rate limit 기억, 메트릭 라벨이 모두 이 값에서 나온다.
// 토큰 원문은 키/라벨/로그 어디에도 남기지 않는다.
type tokenFingerprint struct {
	sum       [sha256.Size]byte
	anonymous bool
}

func fingerprintOf(token string) tokenFingerprint {

	return tokenFingerprint{
		sum:       sha256.Sum256([]byte(token)),
		anonymous: strings.TrimSpace(token) == "",
	}
}

// scopedKey 같은 대상이라도 자격증명이 다르면 응답이 달라질 수 있으므로 지문을 키에 포함한다.
//
// 부수 효과로 토큰이 교체되면 키가 바뀌어 캐시가 자동 무효화된다.
func (f tokenFingerprint) scopedKey(subject string) string {

	return subject + "\x00" + hex.EncodeToString(f.sum[:8])
}

// label 메트릭 라벨용 짧은 지문(32비트). 짧아서 두 토큰이 겹칠 수 있으므로 식별 키로는 쓰지 않는다.
// rate limit 기억은 지문 전체(tokenFingerprint 자체)를 키로 쓴다.
func (f tokenFingerprint) label() string {
	if f.anonymous {

		return "anonymous"
	}

	return hex.EncodeToString(f.sum[:4])
}
