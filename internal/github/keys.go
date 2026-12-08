package github

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/octovault/octovault/internal/lru"
)

// DefaultCacheEntries ETag/자격증명 검증 캐시의 기본 크기.
const DefaultCacheEntries = lru.DefaultEntries

// DefaultCacheBytes ETag 캐시가 담는 내용의 기본 바이트 한도(32MiB). 차트와 kustomize 의 메모리 한도(256Mi)의 8분의
// 1이다. 항목 하나는 많아야 1MB 남짓(contents API 가 내용을 담아 주는 최대 크기)이라 가장 큰 파일도 30개 넘게 담고,
// 보통 크기(수 KB)의 파일이면 이 한도보다 항목 수 한도(DefaultCacheEntries)가 먼저 걸린다. 한도를 넘어 밀려난 파일은
// 다음 poll 에 조건 없이 받을 뿐이다(304 가 아니라 rate limit 을 1 쓴다).
const DefaultCacheBytes int64 = 32 << 20

// tokenFingerprint 토큰의 비가역 지문. 캐시 키, rate limit 기억, 메트릭 라벨이 모두 이 값에서 나온다.
// 토큰 원문은 키/라벨/로그 어디에도 남기지 않는다.
//
// 토큰 없는 요청은 없다. 두 컨트롤러는 토큰을 tokenFromSecret 으로만 읽고, 그것은 빈 토큰 대신 에러를 돌려준다.
type tokenFingerprint struct {
	sum [sha256.Size]byte
}

func fingerprintOf(token string) tokenFingerprint {

	return tokenFingerprint{sum: sha256.Sum256([]byte(token))}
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

	return hex.EncodeToString(f.sum[:4])
}
