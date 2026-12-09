package awssource

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/aws/awserr"
	"github.com/octovault/octovault/internal/extsrc"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
	"github.com/octovault/octovault/internal/ttlcache"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// testAPI 이름마다 out 의 응답(또는 callErr)을 돌려준다. calls 는 SDK 호출 수다.
func testAPI(calls *int, callErr error, value func(ref extsrc.Ref, out string) (extsrc.Value, error)) API[string] {
	return API[string]{
		Provider: extsrc.ProviderAwsSecretsManager,
		CacheKey: func(ref extsrc.Ref) string { return ref.Name },
		Call: func(_ context.Context, ref extsrc.Ref) (string, error) {

			*calls++

			return "out-" + ref.Name, callErr
		},
		Describe: func(ref extsrc.Ref, _ error) string { return "svc: thing " + ref.Name },
		Value:    value,
	}
}

func plainValue(_ extsrc.Ref, out string) (extsrc.Value, error) {
	return extsrc.Value{Data: []byte(out), VersionStages: []string{"S"}}, nil
}

// SDK 에러는 Describe 의 문구와 awserr.Classify 의 요약으로 바뀐다. 분류(일시적)와 원본(로그용)이 그대로 남는다.
func TestSource_SDKErrorIsDescribedAndClassified(t *testing.T) {

	calls := 0
	sdkErr := &smithy.GenericAPIError{Code: "ThrottlingException", Message: "Rate exceeded"}
	s := New(ttlcache.Config{TTL: time.Minute}, testAPI(&calls, sdkErr, plainValue))

	v, err := s.Fetch(context.Background(), extsrc.Ref{Name: "n"})
	require.Error(t, err)
	assert.Equal(t, "svc: thing n: ThrottlingException", err.Error())
	assert.True(t, apierr.IsTemporary(err))
	assert.ErrorIs(t, err, sdkErr)
	assert.Equal(t, extsrc.Value{}, v)

	_, err = s.Fetch(context.Background(), extsrc.Ref{Name: "n"})
	require.Error(t, err)
	assert.Equal(t, 2, calls, "failures are not cached")
}

// 응답을 해석하다 난 에러는 SDK 에러가 아니다. awserr.Classify 를 거치면 "요청을 보내지 못함"(ErrNotSent)이 된다.
// 실패하면 Value 가 무엇을 돌려줬든 빈 값을 돌려준다.
func TestSource_ValueErrorIsNotClassifiedAndYieldsNoValue(t *testing.T) {

	calls := 0
	s := New(ttlcache.Config{TTL: time.Minute}, testAPI(&calls, nil, func(_ extsrc.Ref, out string) (extsrc.Value, error) {
		return extsrc.Value{VersionID: "partial"}, errors.New(out + " has no value")
	}))

	v, err := s.Fetch(context.Background(), extsrc.Ref{Name: "n"})
	require.EqualError(t, err, "out-n has no value")
	assert.NotContains(t, err.Error(), awserr.ErrNotSent)
	assert.False(t, apierr.IsTemporary(err))
	assert.Equal(t, extsrc.Value{}, v)
}

// 캐시 키가 같으면 한 번만 읽고, 돌려준 값을 고쳐도 캐시한 값은 그대로다.
func TestSource_CachesByKeyAndReturnsCopies(t *testing.T) {

	calls := 0
	s := New(ttlcache.Config{TTL: time.Minute}, testAPI(&calls, nil, plainValue))

	v, err := s.Fetch(context.Background(), extsrc.Ref{Name: "n"})
	require.NoError(t, err)
	v.Data[0] = 'X'
	v.VersionStages[0] = "CHANGED"

	v, err = s.Fetch(context.Background(), extsrc.Ref{Name: "n"})
	require.NoError(t, err)
	assert.Equal(t, extsrc.Value{Data: []byte("out-n"), VersionStages: []string{"S"}}, v)
	assert.Equal(t, 1, calls)

	_, err = s.Fetch(context.Background(), extsrc.Ref{Name: "m"})
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}

// 요청 지표는 캐시 뒤에서 센다. AWS 에 간 요청만 결과별로(operation="get") 세고, 캐시가 답한 조회는 세지 않는다.
func TestSource_CountsRequestsBehindTheCache(t *testing.T) {

	value := func(result string) float64 {

		var m dto.Metric
		require.NoError(t, ovmetrics.ExternalRequestsTotal.WithLabelValues(extsrc.ProviderAwsSecretsManager,
			ovmetrics.OperationGet, result).Write(&m))

		return m.GetCounter().GetValue()
	}
	samples := func() uint64 {

		var m dto.Metric
		h := ovmetrics.ExternalRequestDuration.WithLabelValues(extsrc.ProviderAwsSecretsManager,
			ovmetrics.OperationGet).(prometheus.Metric)
		require.NoError(t, h.Write(&m))

		return m.GetHistogram().GetSampleCount()
	}
	okBefore, tempBefore, samplesBefore := value(ovmetrics.ResultOK), value(ovmetrics.ResultTemporary), samples()

	calls := 0
	s := New(ttlcache.Config{TTL: time.Minute}, testAPI(&calls, nil, plainValue))
	for range 3 {
		_, err := s.Fetch(context.Background(), extsrc.Ref{Name: "n"})
		require.NoError(t, err)
	}
	throttled := New(ttlcache.Config{TTL: time.Minute},
		testAPI(&calls, &smithy.GenericAPIError{Code: "ThrottlingException"}, plainValue))
	_, err := throttled.Fetch(context.Background(), extsrc.Ref{Name: "n"})
	require.Error(t, err)

	assert.Equal(t, okBefore+1, value(ovmetrics.ResultOK), "two of the three lookups were cache hits")
	assert.Equal(t, tempBefore+1, value(ovmetrics.ResultTemporary))
	assert.Equal(t, samplesBefore+2, samples())
}

// 캐시 설정(TTL, 시계, 크기 한도)이 그대로 쓰이고, 밀려난 항목 수는 API.Provider 라벨로 지표에 나간다.
// 이전 AWS 지표에 함께 기록되는지는 metrics.CacheEvictHook 의 책임이라 metrics 패키지에서 검증한다.
func TestSource_UsesTheCacheConfigAndCountsEvictions(t *testing.T) {

	evictions := func() float64 {

		var m dto.Metric
		require.NoError(t, ovmetrics.ExternalCacheEvictionsTotal.WithLabelValues(extsrc.ProviderAwsSecretsManager).
			Write(&m))

		return m.GetCounter().GetValue()
	}
	before := evictions()

	calls := 0
	var clock atomic.Int64
	s := New(ttlcache.Config{TTL: time.Minute, MaxEntries: 2, Now: func() time.Time { return time.Unix(0, clock.Load()) }},
		testAPI(&calls, nil, plainValue))
	fetch := func(name string) {

		_, err := s.Fetch(context.Background(), extsrc.Ref{Name: name})
		require.NoError(t, err)
	}

	// 마지막 두 항목만 남는다: 다시 읽어도 요청이 없고, 밀려난 항목은 다시 요청한다.
	for _, name := range []string{"a", "b", "c", "d", "c", "d"} {
		fetch(name)
	}
	assert.Equal(t, 4, calls)
	assert.Equal(t, before+2, evictions())
	fetch("a")
	assert.Equal(t, 5, calls)
	assert.Equal(t, before+3, evictions())

	// TTL 이 지나기 전에는 캐시가 답하고, 지나면 다시 읽는다.
	fetch("a")
	assert.Equal(t, 5, calls)
	clock.Add(int64(time.Minute))
	fetch("a")
	assert.Equal(t, 6, calls)
}
