package metrics

import (
	"context"
	"errors"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/ttlcache"
)

// ExternalCacheEvictionsTotal 외부 시크릿 소스(AWS, NCP 등) 조회 캐시가 크기 한도 때문에 밀어낸 항목 수.
// provider 라벨은 extsrc.Provider* 상수 값이다.
// 계속 늘어나면 서로 다른 참조 수가 그 provider 의 캐시 한도를 넘었다는 뜻이다.
var ExternalCacheEvictionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "octovault_external_cache_evictions_total",
	Help: "Entries evicted from an external secret source lookup cache because it was full.",
}, []string{labelProvider})

// ExternalRequestsTotal 과 ExternalRequestDuration 의 operation 라벨 값. 캐시 하나가 부르는 provider 작업 하나다.
// 한 provider 에서 느리거나 실패하는 것이 어느 작업인지 나눠 보도록 둔다. 값은 이 상수뿐이라 시리즈 수가 늘지 않는다.
const (
	// OperationGet 시크릿 하나의 값을 읽는다. AWS 는 SDK 호출 하나(SDK 의 재시도 포함), NCP 는 상세와 값 두 호출이다.
	OperationGet = "get"

	// OperationList 이름으로 찾기 위해 시크릿 목록 전체를 읽는다(NCP). 페이지마다 호출 하나다.
	OperationList = "list"
)

// ExternalRequestsTotal 의 result 라벨 값.
const (
	// ResultOK 값을 받았다.
	ResultOK = "ok"

	// ResultTemporary 다시 하면 결과가 달라질 수 있는 실패(apierr.IsTemporary: 네트워크, 타임아웃, 5xx, throttling 등).
	ResultTemporary = "temporary"

	// ResultPermanent 그 밖의 실패(없음, 권한, 잘못된 설정, 값 없음). 설정을 고칠 때까지 같은 결과다.
	ResultPermanent = "permanent"
)

// 외부 시크릿 소스 요청 지표. "AWS/NCP 가 실패하거나 느린가"에 답하도록 캐시 뒤에서 provider 에 실제로 간 요청만
// 센다(ExternalLoadHook). 요청 하나는 캐시가 부르는 provider 작업(operation) 하나이고, HTTP 호출은 여러 번일 수
// 있다(SDK 의 재시도, NCP 의 상세와 값, 목록의 페이지). 캐시가 답한 조회를 세면 실패율과 지연이 캐시 적중률만큼 묽어진다. 허용 목록이 거부한
// 조회도 보내지 않은 요청이므로 요청 지표에 넣지 않고 따로 센다(ExternalLookupsDeniedTotal, CountDeniedLookups).
// 요청 지표에 넣으면 정책 거부가 provider 의 실패율에 섞이고, 요청 수와 요청 시간 histogram 의 _count 가 어긋난다.
var (
	// ExternalRequestsTotal provider 에 간 요청 수(operation, 결과별).
	ExternalRequestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "octovault_external_requests_total",
		Help: "Requests to external secret sources behind the lookup cache, by provider, operation (get, list) " +
			"and result (ok, temporary, permanent).",
	}, []string{labelProvider, labelOperation, labelResult})

	// ExternalLookupsDeniedTotal OctoRepository 의 허용 목록이 거부해 provider 에 보내지 않은 조회 수. 보내지 않았으므로
	// ExternalRequestsTotal 에는 없다(GitHub 의 RequestsSuppressedTotal 과 같은 규칙).
	ExternalLookupsDeniedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "octovault_external_lookups_denied_total",
		Help: "External secret lookups an OctoRepository allowlist denied, so no request was sent, by provider.",
	}, []string{labelProvider})

	// ExternalRequestDuration provider 에 간 요청 하나에 걸린 시간. 거부된 조회와 캐시가 답한 조회는 없다.
	// NCP 의 이름 목록은 여러 페이지를 차례로 읽으므로 10초를 넘을 수 있어 버킷을 60초까지 둔다.
	ExternalRequestDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "octovault_external_request_duration_seconds",
		Help: "Duration of requests to external secret sources behind the lookup cache, by provider and operation " +
			"(get, list).",
		Buckets: []float64{.01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60},
	}, []string{labelProvider, labelOperation})
)

// legacyAWSProviders 이전 지표(octovault_aws_cache_evictions_total)에도 기록하는 provider.
// 이 지표가 생기기 전부터 있던 AWS provider 만 해당한다. 새 provider 는 여기에 넣지 않는다.
var legacyAWSProviders = map[string]bool{
	extsrc.ProviderAwsSecretsManager: true,
	extsrc.ProviderAwsParameterStore: true,
}

func init() {

	metrics.Registry.MustRegister(ExternalCacheEvictionsTotal, ExternalRequestsTotal, ExternalLookupsDeniedTotal,
		ExternalRequestDuration)
}

// SourceCacheOptions 외부 소스 provider 의 값 캐시에 거는 옵션: eviction 수(CacheEvictHook), 요청 지표
// (ExternalLoadHook, get), 돌려줄 때마다 복사(clone). 지표는 캐시 뒤에서 센다. 모든 provider 가 값 캐시를 이것으로
// 만들어, 새 provider 가 훅 하나를 빠뜨려 그 provider 의 지표가 조용히 비는 일이 없게 한다.
func SourceCacheOptions[V any](provider string, clone func(V) V) []ttlcache.Option[V] {

	return []ttlcache.Option[V]{
		ttlcache.WithEvictHook[V](CacheEvictHook(provider)),
		ttlcache.WithLoadHook[V](ExternalLoadHook(provider, OperationGet)),
		ttlcache.WithClone(clone),
	}
}

// CacheEvictHook provider 의 조회 캐시에 걸 eviction 훅(ttlcache.WithEvictHook)을 만든다.
// 이전 지표에도 기록할지는 provider 이름으로 여기서 정한다. 호출하는 쪽이 고르지 않으므로
// 새 provider 가 AWS 지표를 부풀리거나, AWS provider 가 이전 지표를 빠뜨릴 수 없다.
func CacheEvictHook(provider string) func(n int) {

	external := ExternalCacheEvictionsTotal.WithLabelValues(provider)
	var legacy prometheus.Counter
	if legacyAWSProviders[provider] {

		legacy = AWSCacheEvictionsTotal.WithLabelValues(provider)
	}

	return func(n int) {

		external.Add(float64(n))
		if legacy != nil {

			legacy.Add(float64(n))
		}
	}
}

// ExternalLoadHook provider 의 조회 캐시에 걸 load 훅(ttlcache.WithLoadHook)을 만든다. 캐시가 provider 를 부를 때마다
// 그 결과와 시간을 기록한다. 캐시 뒤에서 세므로 캐시가 답한 조회와 진행 중인 요청에 합류한 조회는 세지 않는다.
// operation 은 그 캐시가 부르는 작업(Operation* 상수)이다. 작업이 다른 캐시는 같은 operation 을 쓰지 않는다.
func ExternalLoadHook(provider, operation string) func(elapsed time.Duration, err error) {

	ok := ExternalRequestsTotal.WithLabelValues(provider, operation, ResultOK)
	temporary := ExternalRequestsTotal.WithLabelValues(provider, operation, ResultTemporary)
	permanent := ExternalRequestsTotal.WithLabelValues(provider, operation, ResultPermanent)
	duration := ExternalRequestDuration.WithLabelValues(provider, operation)

	return func(elapsed time.Duration, err error) {

		// 자격증명이나 리전이 없어 보내지 못한 요청은 provider 에 가지 않았다. 허용 목록이 거부한 조회처럼 세지 않는다.
		// 그 실패는 OctoVault 의 Ready reason 과 로그에 남는다.
		if apierr.IsNotSent(err) {

			return
		}

		duration.Observe(elapsed.Seconds())
		switch {
		case err == nil:
			ok.Inc()
		case apierr.IsTemporary(err):
			temporary.Inc()
		default:
			permanent.Inc()
		}
	}
}

// CountDeniedLookups 정책이 거부한 조회(*extsrc.DeniedError)를 ExternalLookupsDeniedTotal 로 세는 extsrc.Middleware.
// 정책 middleware 보다 바깥에 둔다(extsrc.NewRegistry 의 앞쪽). 거부된 조회는 provider 를 부르지 않으므로 요청
// 지표(수와 시간)에는 기록하지 않는다. 그 밖의 결과는 provider 의 캐시가 ExternalLoadHook 으로 센다.
func CountDeniedLookups(spec extsrc.Spec, next extsrc.Source) extsrc.Source {

	denied := ExternalLookupsDeniedTotal.WithLabelValues(spec.Provider)

	return extsrc.SourceFunc(func(ctx context.Context, ref extsrc.Ref) (extsrc.Value, error) {

		v, err := next.Fetch(ctx, ref)
		if _, ok := errors.AsType[*extsrc.DeniedError](err); ok {

			denied.Inc()
		}

		return v, err
	})
}
