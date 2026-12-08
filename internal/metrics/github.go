package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// 지표 라벨 이름. 같은 이름을 쓰는 지표끼리 PromQL 로 이어 볼 수 있게 한 곳에서 정한다.
const (
	labelResource   = "resource"
	labelCredential = "credential"
	labelKind       = "kind"
	labelCode       = "code"
)

// 토큰별 GitHub REST API 사용량. 컨트롤러가 rate limit 에 얼마나 근접했는지 미리 알 수 있도록 응답 헤더의 값을
// 내보낸다. 값은 github.TokenGate 가 수집할 때 만든다(prometheus.Collector). 그래서 리셋 시각이 지난 값과 더는
// 쓰지 않는 토큰의 값은 사라진다. GaugeVec 으로 두면 교체된 토큰의 마지막 값이 영원히 남는다.
var (
	// RateLimitRemainingDesc 현재 윈도우에서 남은 요청 수 (X-RateLimit-Remaining)
	RateLimitRemainingDesc = prometheus.NewDesc("octovault_github_rate_limit_remaining",
		"Remaining GitHub REST API requests in the current window, per credential.",
		[]string{labelResource, labelCredential}, nil)

	// RateLimitTotalDesc 윈도우 전체 허용량 (X-RateLimit-Limit)
	RateLimitTotalDesc = prometheus.NewDesc("octovault_github_rate_limit_total",
		"Total GitHub REST API request allowance in the current window, per credential.",
		[]string{labelResource, labelCredential}, nil)

	// RateLimitResetDesc 윈도우가 리셋되는 unix timestamp (X-RateLimit-Reset)
	RateLimitResetDesc = prometheus.NewDesc("octovault_github_rate_limit_reset_timestamp_seconds",
		"Unix timestamp at which the GitHub REST API rate limit window resets.",
		[]string{labelResource, labelCredential}, nil)

	// RateLimitLabelCollisionsDesc credential 라벨(토큰 지문의 앞 32비트)이 다른 토큰과 겹쳐 내보내지 않은 사용량
	// 수. 라벨 하나에는 남은 수가 가장 적은 토큰의 값만 내보낸다. 0 이 아니면 위 게이지가 여러 토큰을 합친 값이다.
	RateLimitLabelCollisionsDesc = prometheus.NewDesc("octovault_github_rate_limit_label_collisions",
		"GitHub rate limit usage values not exported because another credential has the same credential label.",
		nil, nil)
)

// GitHub REST API 요청 관측 지표.
var (
	// RequestsTotal 실제로 GitHub에 나간 요청 수를 상태코드별로 집계
	RequestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "octovault_github_requests_total",
		Help: "GitHub REST API requests issued by octovault, by endpoint kind and status code.",
	}, []string{labelKind, labelCode})

	// ConditionalHitsTotal 304 응답 수. rate limit에 카운트되지 않는 요청이므로
	// 이 값이 RequestsTotal 대비 높을수록 캐시가 잘 동작하는 것이다.
	ConditionalHitsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "octovault_github_conditional_hits_total",
		Help: "GitHub responses served as 304 Not Modified, which do not count against the rate limit.",
	}, []string{labelKind})

	// RateLimitedTotal rate limit 때문에 거절된 요청 수 (403 with remaining=0, 429)
	RateLimitedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "octovault_github_rate_limited_total",
		Help: "GitHub requests rejected because a rate limit was exhausted.",
	}, []string{labelKind})

	// AWSCacheEvictionsTotal AWS 조회 캐시가 크기 한도 때문에 밀어낸 항목 수.
	// 계속 늘어나면 서로 다른 참조 수가 한도(AWS_CACHE_MAX_ENTRIES)를 넘었다는 뜻이다.
	// 기존 대시보드·알림 호환을 위해 AWS provider 는 CacheEvictHook 을 통해 계속 기록한다.
	//
	// Deprecated: ExternalCacheEvictionsTotal 을 쓴다.
	AWSCacheEvictionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "octovault_aws_cache_evictions_total",
		Help: "Entries evicted from an AWS lookup cache because it was full (deprecated: use octovault_external_cache_evictions_total).",
	}, []string{"provider"})

	// RequestsSuppressedTotal 토큰이 rate limit 이나 401 로 기억돼 있어 보내지 않은 요청 수. reason 은
	// rate_limited 또는 rejected_token 이다. 요청을 보내지 않으므로 RequestsTotal 에는 없다.
	RequestsSuppressedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "octovault_github_requests_suppressed_total",
		Help: "GitHub requests not sent because the credential is rate limited or was rejected with 401, by endpoint kind and reason.",
	}, []string{labelKind, "reason"})

	// CredentialCheckCacheTotal OctoRepository 자격증명 검증 캐시의 hit/miss
	CredentialCheckCacheTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "octovault_github_credential_check_cache_total",
		Help: "OctoRepository credential verification cache lookups.",
	}, []string{"result"})
)

func init() {
	metrics.Registry.MustRegister(
		RequestsTotal,
		RequestsSuppressedTotal,
		ConditionalHitsTotal,
		RateLimitedTotal,
		CredentialCheckCacheTotal,
		AWSCacheEvictionsTotal,
	)
}
