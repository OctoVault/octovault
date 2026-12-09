package metrics

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/ttlcache"
)

func counterValue(t *testing.T, c prometheus.Counter) float64 {

	t.Helper()

	var m dto.Metric
	if err := c.Write(&m); err != nil {

		t.Fatalf("write metric: %v", err)
	}

	return m.GetCounter().GetValue()
}

// 이전부터 있던 AWS provider 는 두 지표에 모두 기록해야 기존 대시보드가 깨지지 않는다.
func TestCacheEvictHook_LegacyAWSProvidersRecordBoth(t *testing.T) {
	for _, provider := range []string{extsrc.ProviderAwsSecretsManager, extsrc.ProviderAwsParameterStore} {
		external := ExternalCacheEvictionsTotal.WithLabelValues(provider)
		legacy := AWSCacheEvictionsTotal.WithLabelValues(provider)
		beforeExternal, beforeLegacy := counterValue(t, external), counterValue(t, legacy)

		CacheEvictHook(provider)(3)

		if got := counterValue(t, external) - beforeExternal; got != 3 {

			t.Fatalf("%s: external evictions +%v, want +3", provider, got)
		}
		if got := counterValue(t, legacy) - beforeLegacy; got != 3 {

			t.Fatalf("%s: legacy evictions +%v, want +3", provider, got)
		}
	}
}

// 새 provider 가 이전 AWS 지표에 섞여 들어가면 AWS 대시보드 수치가 부풀려진다.
func TestCacheEvictHook_OtherProvidersSkipLegacyMetric(t *testing.T) {

	const provider = "SomeNewProvider"

	external := ExternalCacheEvictionsTotal.WithLabelValues(provider)
	beforeExternal := counterValue(t, external)

	CacheEvictHook(provider)(2)

	if got := counterValue(t, external) - beforeExternal; got != 2 {

		t.Fatalf("external evictions +%v, want +2", got)
	}

	if n := seriesCount(AWSCacheEvictionsTotal, provider); n != 0 {

		t.Fatalf("legacy metric has a %q series", provider)
	}
}

// seriesCount vec 에서 provider 라벨을 가진 시리즈 수. WithLabelValues 로 조회하면
// 시리즈가 새로 생기므로 Collect 로 확인한다.
func seriesCount(vec prometheus.Collector, provider string) int {

	ch := make(chan prometheus.Metric, 64)
	go func() {

		vec.Collect(ch)
		close(ch)
	}()

	n := 0
	for m := range ch {
		var d dto.Metric
		if err := m.Write(&d); err != nil {

			continue
		}
		for _, l := range d.GetLabel() {
			if l.GetName() == labelProvider && l.GetValue() == provider {

				n++
			}
		}
	}

	return n
}

// externalRequests provider 의 operation 하나의 결과별 요청 수와 요청 시간 표본 수.
func externalRequests(t *testing.T, provider, operation string) (map[string]float64, uint64) {

	t.Helper()

	got := map[string]float64{}
	for _, result := range []string{ResultOK, ResultTemporary, ResultPermanent} {
		got[result] = counterValue(t, ExternalRequestsTotal.WithLabelValues(provider, operation, result))
	}

	var m dto.Metric
	require.NoError(t, ExternalRequestDuration.WithLabelValues(provider, operation).(prometheus.Metric).Write(&m))

	return got, m.GetHistogram().GetSampleCount()
}

// load 훅은 요청 하나를 결과(성공, 일시적 실패, 영구 실패)로 세고 그 시간을 기록한다. 일시적인지는 파이프라인과
// 같은 기준(apierr.IsTemporary)이다.
func TestExternalLoadHook_CountsEachRequestByResult(t *testing.T) {

	const provider = "LoadHookTestProvider"
	hook := ExternalLoadHook(provider, OperationGet)

	hook(50*time.Millisecond, nil)
	hook(time.Second, apierr.Temporary("ThrottlingException", errors.New("rate exceeded")))
	hook(10*time.Millisecond, errors.New("aws sm: secret \"x\" not found"))

	got, samples := externalRequests(t, provider, OperationGet)
	assert.Equal(t, map[string]float64{ResultOK: 1, ResultTemporary: 1, ResultPermanent: 1}, got)
	assert.EqualValues(t, 3, samples)
}

// 보내지 못한 요청(자격증명이나 리전 없음)은 provider 에 가지 않았으므로 요청 수에도 시간에도 없다. 감싼 에러가
// 일시적이어도 마찬가지다.
func TestExternalLoadHook_SkipsRequestsNotSent(t *testing.T) {

	const provider = "NotSentTestProvider"
	hook := ExternalLoadHook(provider, OperationGet)

	hook(time.Millisecond, apierr.NotSent(apierr.New("request not sent", errors.New("no credentials"))))
	hook(time.Second, fmt.Errorf("ncp sm: %w", apierr.NotSent(apierr.Temporary("token exchange", errors.New("503")))))
	hook(time.Millisecond, nil)

	got, samples := externalRequests(t, provider, OperationGet)
	assert.Equal(t, map[string]float64{ResultOK: 1, ResultTemporary: 0, ResultPermanent: 0}, got)
	assert.EqualValues(t, 1, samples)
}

// 한 provider 의 operation 은 서로 다른 시리즈다. NCP 의 이름 목록(여러 페이지)과 값 읽기가 한 시리즈에 섞이면
// 어느 쪽이 느리거나 실패하는지 알 수 없다.
func TestExternalLoadHook_SeparatesOperations(t *testing.T) {

	const provider = "OperationTestProvider"
	list, get := ExternalLoadHook(provider, OperationList), ExternalLoadHook(provider, OperationGet)

	list(20*time.Second, apierr.Temporary("timeout", errors.New("list timed out")))
	get(30*time.Millisecond, nil)
	get(40*time.Millisecond, nil)

	gotList, listSamples := externalRequests(t, provider, OperationList)
	assert.Equal(t, map[string]float64{ResultOK: 0, ResultTemporary: 1, ResultPermanent: 0}, gotList)
	assert.EqualValues(t, 1, listSamples)

	gotGet, getSamples := externalRequests(t, provider, OperationGet)
	assert.Equal(t, map[string]float64{ResultOK: 2, ResultTemporary: 0, ResultPermanent: 0}, gotGet)
	assert.EqualValues(t, 2, getSamples)
}

// 정책이 거부한 조회는 provider 에 보낸 요청이 아니므로 요청 지표(수와 시간)에는 없고 거부 지표에만 센다. 요청
// 지표에 섞으면 provider 의 실패율에 정책 거부가 들어가고, 요청 수와 요청 시간 histogram 의 _count 가 어긋난다.
// 다른 결과는 이 middleware 가 세지 않는다(캐시 뒤의 load 훅이 센다).
func TestCountDeniedLookups(t *testing.T) {

	const provider = "DeniedTestProvider"
	spec := extsrc.Spec{Provider: provider}
	denied := &extsrc.DeniedError{Reason: "NotAllowed", Message: "no"}
	boom := errors.New("boom")

	for _, err := range []error{nil, boom, denied} {

		src := CountDeniedLookups(spec, extsrc.SourceFunc(func(context.Context, extsrc.Ref) (extsrc.Value, error) {
			return extsrc.Value{VersionID: "v"}, err
		}))
		v, gotErr := src.Fetch(context.Background(), extsrc.Ref{Name: "n"})
		assert.Equal(t, extsrc.Value{VersionID: "v"}, v, "the result passes through unchanged")
		assert.Equal(t, err, gotErr)
	}

	assert.Equal(t, 1.0, counterValue(t, ExternalLookupsDeniedTotal.WithLabelValues(provider)))
	assert.Zero(t, seriesCount(ExternalRequestsTotal, provider), "a denied lookup is not a request")
	assert.Zero(t, seriesCount(ExternalRequestDuration, provider), "a denied lookup has no request duration")
}

// 외부 소스의 값 캐시는 SourceCacheOptions 로 만들면 요청 지표와 eviction 지표가 함께 걸리고, 돌려준 값을 고쳐도 캐시에
// 남은 값은 바뀌지 않는다.
func TestSourceCacheOptions(t *testing.T) {

	const provider = "SourceCacheOptionsTestProvider"
	c := ttlcache.NewFromConfig(ttlcache.Config{TTL: time.Minute, MaxEntries: 1},
		SourceCacheOptions(provider, func(v []byte) []byte { return append([]byte(nil), v...) })...)
	load := func(v string) func(context.Context) ([]byte, error) {
		return func(context.Context) ([]byte, error) { return []byte(v), nil }
	}

	got, err := c.Get(context.Background(), "a", load("v"))
	require.NoError(t, err)
	got[0] = 'X'
	again, err := c.Get(context.Background(), "a", load("other"))
	require.NoError(t, err)
	assert.Equal(t, "v", string(again), "the cached value is cloned")

	_, err = c.Get(context.Background(), "b", load("w"))
	require.NoError(t, err)

	requests, _ := externalRequests(t, provider, OperationGet)
	assert.Equal(t, map[string]float64{ResultOK: 2, ResultTemporary: 0, ResultPermanent: 0}, requests)
	assert.InDelta(t, 1, counterValue(t, ExternalCacheEvictionsTotal.WithLabelValues(provider)), 0)
}
