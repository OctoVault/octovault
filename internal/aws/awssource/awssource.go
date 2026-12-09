// Package awssource AWS 외부 소스(Secrets Manager, Parameter Store)가 함께 쓰는 뼈대.
//
// 두 서비스의 조회는 캐시(크기 한도, TTL, copy-on-read, eviction 과 요청 지표), SDK 에러 분류(awserr.Classify), 실패 시
// 빈 값을 돌려주는 규칙까지 같다. 그것을 여기서 한 번만 하고, 서비스마다 다른 것(캐시 키, SDK 호출, 에러 문구,
// 응답 해석)만 API 로 받는다. 서비스마다 따로 두면 한쪽에만 고친 것이 남는다(예전에는 실패할 때 Secrets Manager 만
// 버전 정보를 돌려줬다).
package awssource

import (
	"context"
	"fmt"

	"github.com/octovault/octovault/internal/aws/awserr"
	"github.com/octovault/octovault/internal/extsrc"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
	"github.com/octovault/octovault/internal/ttlcache"
)

// API AWS 서비스 하나에서 값을 읽는 방법. Out 은 SDK 호출의 응답 타입이다.
type API[Out any] struct {
	// Provider status 와 지표의 provider 이름(extsrc.Provider*).
	Provider string

	// CacheKey ref 의 캐시 키. 응답을 바꾸는 ref 의 필드는 모두 넣는다.
	CacheKey func(ref extsrc.Ref) string

	// Call SDK 호출. 에러는 SDK 가 돌려준 그대로 돌려준다. 분류는 Source 가 한다.
	Call func(ctx context.Context, ref extsrc.Ref) (Out, error)

	// Describe Call 의 에러 앞에 붙일 문구(예: aws sm: secret "x" not found). status 로 나가므로 시도마다 바뀌는
	// 값을 넣지 않는다. 그 뒤에는 awserr.Classify 의 요약이 붙는다.
	Describe func(ref extsrc.Ref, err error) string

	// Value 성공한 응답을 값으로 바꾼다. 응답에 쓸 값이 없으면 에러를 돌려준다. 같은 응답이 다시 오므로 영구 실패다.
	Value func(ref extsrc.Ref, out Out) (extsrc.Value, error)
}

// Source API 를 캐시와 함께 extsrc.Source 로 쓴다.
type Source struct {
	cache    *ttlcache.Cache[extsrc.Value]
	cacheKey func(ref extsrc.Ref) string
	load     func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error)
}

// New cache 설정으로 api 를 읽는 Source 를 만든다.
func New[Out any](cache ttlcache.Config, api API[Out]) *Source {

	return &Source{
		cache: ttlcache.NewFromConfig(cache,
			ttlcache.WithEvictHook[extsrc.Value](ovmetrics.CacheEvictHook(api.Provider)),
			ttlcache.WithLoadHook[extsrc.Value](ovmetrics.ExternalLoadHook(api.Provider, ovmetrics.OperationGet)),
			ttlcache.WithClone(extsrc.Value.Clone)),
		cacheKey: api.CacheKey,
		load: func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

			out, err := api.Call(ctx, ref)
			if err != nil {

				return extsrc.Value{}, fmt.Errorf("%s: %w", api.Describe(ref, err), awserr.Classify(err))
			}

			return api.Value(ref, out)
		},
	}
}

// Start ctx 가 끝날 때까지 캐시에서 만료된 값을 지운다(manager.Runnable, ttlcache.Cache.Start).
func (s *Source) Start(ctx context.Context) error {
	return s.cache.Start(ctx)
}

// Fetch ref 의 값. 캐시에 있으면 그 사본을 돌려주고, 없으면 읽어서 캐시한다. 실패는 캐시하지 않고, 실패하면 빈 값을
// 돌려준다.
func (s *Source) Fetch(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

	v, err := s.cache.Get(ctx, s.cacheKey(ref), func(ctx context.Context) (extsrc.Value, error) {
		return s.load(ctx, ref)
	})
	if err != nil {

		return extsrc.Value{}, err
	}

	return v, nil
}
