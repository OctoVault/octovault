package github

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/httpbody"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
)

func secondaryLimited() *http.Response {

	return jsonResp(http.StatusForbidden, map[string]string{"message": "You have exceeded a secondary rate limit."})
}

// observeOn 지금 허용한 요청의 응답을 바로 받은 것처럼 observe 한다.
func observeOn(g *TokenGate, token string, resp *http.Response) *RateLimitError {

	meta := requestMeta{kind: "test-gate", token: token, fp: fingerprintOf(token), admittedAt: g.now()}
	var peek []byte
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {

		peek = peekBody(resp, httpbody.MaxErrorBytes)
	}

	return g.observe(meta, resp, peek)
}

// 같은 토큰의 요청 여럿이 동시에 secondary rate limit 을 받아도 대기 구간은 하나다. 응답마다 연속 횟수를 올리면
// 한 번의 버스트로 곧바로 1시간을 기다린다. GitHub 는 최소 1분, 기다린 뒤에도 걸리면 지수적으로 늘리라고 한다.
func TestTokenGate_ConcurrentSecondaryLimitsOpenOneWindow(t *testing.T) {

	now := time.Unix(1_700_000_000, 0)
	g := NewTokenGate(func() time.Time { return now })

	for range 8 {

		rle := observeOn(g, "tok", secondaryLimited())
		require.NotNil(t, rle)
		require.Equal(t, SecondaryRateLimitBackoff, rle.RetryAfter)
	}

	// 기다린 뒤에도 걸리면 두 배.
	now = now.Add(SecondaryRateLimitBackoff)
	require.Equal(t, 2*SecondaryRateLimitBackoff, observeOn(g, "tok", secondaryLimited()).RetryAfter)

	// 한 번이라도 통과하면 처음부터 센다.
	now = now.Add(2 * SecondaryRateLimitBackoff)
	require.Nil(t, observeOn(g, "tok", jsonResp(http.StatusOK, nil)))
	require.Equal(t, SecondaryRateLimitBackoff, observeOn(g, "tok", secondaryLimited()).RetryAfter)
}

// 대기 중인 토큰은 보내지 않고 거절한다. 남은 시간을 돌려주고, 보내지 않은 요청은 따로 센다.
func TestTokenGate_AdmitRefusesWhileLimitedAndCountsIt(t *testing.T) {

	now := time.Unix(1_700_000_000, 0)
	g := NewTokenGate(func() time.Time { return now })
	meta := requestMeta{kind: "test-admit", token: "tok", fp: fingerprintOf("tok")}
	suppressed := func(reason string) float64 {
		var m dto.Metric
		require.NoError(t, ovmetrics.RequestsSuppressedTotal.WithLabelValues("test-admit", reason).Write(&m))

		return m.GetCounter().GetValue()
	}
	base := suppressed("rate_limited")

	require.NoError(t, g.admit(&meta))
	require.NotNil(t, observeOn(g, "tok", secondaryLimited()))

	now = now.Add(20 * time.Second)
	rle, ok := errors.AsType[*RateLimitError](g.admit(&meta))
	require.True(t, ok)
	require.Equal(t, 40*time.Second, rle.RetryAfter)
	require.Equal(t, base+1, suppressed("rate_limited"))

	now = now.Add(40 * time.Second)
	require.NoError(t, g.admit(&meta))

	// 401 은 RejectedTokenTTL 동안 기억한다.
	rejected := suppressed("rejected_token")
	require.Nil(t, observeOn(g, "tok", jsonResp(http.StatusUnauthorized, nil)))
	require.ErrorAs(t, g.admit(&meta), new(*AccessDeniedError))
	require.Equal(t, rejected+1, suppressed("rejected_token"))
}

func usageResp(remaining int, reset time.Time) *http.Response {

	resp := jsonResp(http.StatusOK, nil)
	resp.Header.Set("X-RateLimit-Resource", "core")
	resp.Header.Set("X-RateLimit-Limit", "5000")
	resp.Header.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
	resp.Header.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))

	return resp
}

func collected(t *testing.T, g *TokenGate) string {

	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	require.NoError(t, reg.Register(g))
	families, err := reg.Gather()
	require.NoError(t, err)

	var b strings.Builder
	for _, mf := range families {
		for _, m := range mf.GetMetric() {

			b.WriteString(mf.GetName())
			for _, l := range m.GetLabel() {

				b.WriteString(" " + l.GetName() + "=" + l.GetValue())
			}
			b.WriteString(" " + strconv.FormatFloat(m.GetGauge().GetValue(), 'f', -1, 64) + "\n")
		}
	}

	return b.String()
}

// 사용량 게이지는 수집할 때 만든다. 리셋 시각이 지난 값은 내보내지 않는다(남은 수가 한도로 돌아갔으므로).
// 교체된 토큰의 마지막 값이 남아 있으면 더는 쓰지 않는 토큰 때문에 알림이 계속 울린다.
func TestTokenGate_UsageMetricsExpireWithTheWindow(t *testing.T) {

	now := time.Unix(1_700_000_000, 0)
	g := NewTokenGate(func() time.Time { return now })
	reset := now.Add(30 * time.Minute)

	require.Nil(t, observeOn(g, "old", usageResp(3, reset)))
	require.Nil(t, observeOn(g, "new", usageResp(4990, reset.Add(time.Hour))))

	out := collected(t, g)
	old, cur := fingerprintOf("old").label(), fingerprintOf("new").label()
	require.Contains(t, out, "octovault_github_rate_limit_remaining credential="+old+" resource=core 3\n")
	require.Contains(t, out, "octovault_github_rate_limit_total credential="+old+" resource=core 5000\n")
	require.Contains(t, out, "octovault_github_rate_limit_reset_timestamp_seconds credential="+old+" resource=core "+
		strconv.FormatInt(reset.Unix(), 10)+"\n")

	now = reset
	out = collected(t, g)
	require.NotContains(t, out, "credential="+old)
	require.Contains(t, out, "octovault_github_rate_limit_remaining credential="+cur+" resource=core 4990\n")
}

// 오래 쓰지 않았고 대기 중인 것도 없는 토큰은 새 토큰을 기억할 때 잊는다. 교체된 Secret 의 기록이 쌓이지 않는다.
func TestTokenGate_ForgetsIdleTokens(t *testing.T) {

	now := time.Unix(1_700_000_000, 0)
	g := NewTokenGate(func() time.Time { return now })

	require.Nil(t, observeOn(g, "idle", jsonResp(http.StatusOK, nil)))
	require.Nil(t, observeOn(g, "rejected", jsonResp(http.StatusUnauthorized, nil)))

	now = now.Add(idleTokenTTL)
	require.Nil(t, observeOn(g, "new", jsonResp(http.StatusOK, nil)))

	g.mu.Lock()
	defer g.mu.Unlock()
	require.NotContains(t, g.tokens, fingerprintOf("idle"))
	require.Contains(t, g.tokens, fingerprintOf("new"))
}

// 메트릭 라벨은 지문의 앞 32비트라 두 토큰이 겹칠 수 있다(789b970). 겹쳐도 같은 이름과 라벨의 시계열을 두 번
// 내보내면 안 된다. Registry.Gather 가 실패해 /metrics 전체가 500 이 된다(controller-runtime 은
// promhttp.HTTPErrorOnError 로 내보낸다). 라벨마다 남은 수가 가장 적은 값 하나만 내보내고, 가려진 토큰 수를 센다.
func TestTokenGate_CollectEmitsOneSeriesPerSharedLabel(t *testing.T) {

	now := time.Unix(1_700_000_000, 0)
	g := NewTokenGate(func() time.Time { return now })
	reset := now.Add(30 * time.Minute)

	var a, b tokenFingerprint
	copy(a.sum[:], "same-prefix-aaaaaaaaaaaaaaaaaaaa")
	copy(b.sum[:], "same-prefix-bbbbbbbbbbbbbbbbbbbb")
	require.Equal(t, a.label(), b.label())
	require.NotEqual(t, a, b)

	require.Nil(t, g.observe(requestMeta{kind: "test-gate", token: "a", fp: a}, usageResp(4000, reset), nil))
	require.Nil(t, g.observe(requestMeta{kind: "test-gate", token: "b", fp: b}, usageResp(7, reset.Add(time.Minute)), nil))
	require.Nil(t,
		g.observe(requestMeta{kind: "test-gate", token: "c", fp: fingerprintOf("c")}, usageResp(4990, reset), nil))

	out := collected(t, g)
	require.Equal(t, 1, strings.Count(out, "octovault_github_rate_limit_remaining credential="+a.label()+" "), out)
	require.Contains(t, out, "octovault_github_rate_limit_remaining credential="+a.label()+" resource=core 7\n")
	require.Contains(t, out, "octovault_github_rate_limit_reset_timestamp_seconds credential="+a.label()+" resource=core "+
		strconv.FormatInt(reset.Add(time.Minute).Unix(), 10)+"\n")
	require.Contains(t, out,
		"octovault_github_rate_limit_remaining credential="+fingerprintOf("c").label()+" resource=core 4990\n")
	require.Contains(t, out, "octovault_github_rate_limit_label_collisions 1\n")

	// 겹치지 않으면 0 이다.
	now = reset.Add(time.Minute)
	require.Contains(t, collected(t, g), "octovault_github_rate_limit_label_collisions 0\n")
}

// 성공 응답(2xx/304)이 core 의 남은 수 0 과 아직 오지 않은 리셋 시각을 알려 주면, 다음 요청은 403 을 받을 것이 분명하다.
// GitHub 는 리셋 시각 전에는 다시 보내지 말라고 하고, go-github 도 보내기 전에 막는다(checkRateLimitBeforeDo).
// 응답 자체는 성공이므로 그대로 돌려주고, 대기는 리셋 시각까지 primary 로 연다. secondary 연속 횟수는 건드리지 않는다.
func TestTokenGate_ExhaustedQuotaOnSuccessOpensPrimaryWait(t *testing.T) {

	now := time.Unix(1_700_000_000, 0)
	g := NewTokenGate(func() time.Time { return now })
	meta := requestMeta{kind: "test-gate", token: "tok", fp: fingerprintOf("tok")}
	reset := now.Add(10 * time.Minute)

	require.Nil(t, observeOn(g, "tok", usageResp(0, reset)))

	rle, ok := errors.AsType[*RateLimitError](g.admit(&meta))
	require.True(t, ok)
	require.Equal(t, LimitPrimary, rle.Kind)
	require.Equal(t, 10*time.Minute, rle.RetryAfter)
	require.Equal(t, http.StatusForbidden, rle.StatusCode)

	now = reset
	require.NoError(t, g.admit(&meta))

	// 304 도 같다.
	notModified := usageResp(0, now.Add(time.Minute))
	notModified.StatusCode = http.StatusNotModified
	require.Nil(t, observeOn(g, "tok", notModified))
	require.Error(t, g.admit(&meta))

	// 대기를 열어도 secondary 연속 횟수는 그대로다.
	now = now.Add(time.Minute)
	require.Equal(t, SecondaryRateLimitBackoff, observeOn(g, "tok", secondaryLimited()).RetryAfter)

	// 리셋 시각이 지났거나 모르는 값, core 가 아닌 자원(search)의 0 은 막지 않는다.
	other := requestMeta{kind: "test-gate", token: "other", fp: fingerprintOf("other")}
	require.Nil(t, observeOn(g, "other", usageResp(0, now)))
	require.NoError(t, g.admit(&other))
	search := usageResp(0, now.Add(time.Minute))
	search.Header.Set("X-RateLimit-Resource", "search")
	require.Nil(t, observeOn(g, "other", search))
	require.NoError(t, g.admit(&other))
}

// 대기 구간이 열리기 전에 허용한 요청의 성공 응답은 "기다린 뒤에는 통과했다"는 뜻이 아니다. 그 응답이 연속 횟수를
// 지우면 버스트 중에도 대기가 1분에 머문다. 연속 횟수는 지금 대기가 열린 뒤에 허용한 요청이 통과했을 때만 지운다.
func TestTokenGate_StaleSuccessDoesNotResetSecondaryStreak(t *testing.T) {

	now := time.Unix(1_700_000_000, 0)
	g := NewTokenGate(func() time.Time { return now })
	early := requestMeta{kind: "test-gate", token: "tok", fp: fingerprintOf("tok")}
	require.NoError(t, g.admit(&early))

	now = now.Add(time.Second)
	require.Equal(t, SecondaryRateLimitBackoff, observeOn(g, "tok", secondaryLimited()).RetryAfter)

	// 대기가 열리기 전에 나간 요청이 늦게 성공한다.
	now = now.Add(time.Second)
	require.Nil(t, g.observe(early, jsonResp(http.StatusOK, nil), nil))

	now = now.Add(SecondaryRateLimitBackoff)
	require.Equal(t, 2*SecondaryRateLimitBackoff, observeOn(g, "tok", secondaryLimited()).RetryAfter)

	// 대기가 끝난 뒤 허용한 요청이 통과하면 처음부터 센다.
	now = now.Add(2 * SecondaryRateLimitBackoff)
	require.Nil(t, observeOn(g, "tok", jsonResp(http.StatusOK, nil)))
	require.Equal(t, SecondaryRateLimitBackoff, observeOn(g, "tok", secondaryLimited()).RetryAfter)
}
