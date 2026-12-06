package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/octovault/octovault/internal/extsrc"
)

// ExternalCacheEvictionsTotal 외부 시크릿 소스(AWS, NCP 등) 조회 캐시가 크기 한도 때문에 밀어낸 항목 수.
// provider 라벨은 extsrc.Provider* 상수 값이다.
// 계속 늘어나면 서로 다른 참조 수가 그 provider 의 캐시 한도를 넘었다는 뜻이다.
var ExternalCacheEvictionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "octovault_external_cache_evictions_total",
	Help: "Entries evicted from an external secret source lookup cache because it was full.",
}, []string{"provider"})

// legacyAWSProviders 이전 지표(octovault_aws_cache_evictions_total)에도 기록하는 provider.
// 이 지표가 생기기 전부터 있던 AWS provider 만 해당한다. 새 provider 는 여기에 넣지 않는다.
var legacyAWSProviders = map[string]bool{
	extsrc.ProviderAwsSecretsManager: true,
	extsrc.ProviderAwsParameterStore: true,
}

func init() {

	metrics.Registry.MustRegister(ExternalCacheEvictionsTotal)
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
