package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/octovault/octovault/internal/extsrc"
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
func seriesCount(vec *prometheus.CounterVec, provider string) int {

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
			if l.GetName() == "provider" && l.GetValue() == provider {

				n++
			}
		}
	}

	return n
}
