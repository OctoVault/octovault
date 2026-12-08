package github

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	ovmetrics "github.com/octovault/octovault/internal/metrics"
)

const (
	// MinRateLimitBackoff 리셋 시각이 이미 지난 것으로 계산될 때의 하한
	MinRateLimitBackoff = 5 * time.Second

	// MaxRateLimitBackoff GitHub가 비정상적으로 먼 리셋 시각을 주더라도 이 이상은 기다리지 않는다
	MaxRateLimitBackoff = time.Hour

	// FallbackRateLimitBackoff 헤더가 전혀 없을 때 사용
	FallbackRateLimitBackoff = time.Minute

	// SecondaryRateLimitBackoff Retry-After 없이 secondary rate limit 을 받았을 때의 첫 대기 시간. GitHub 는 이때
	// 최소 1분을 기다리고, 계속 걸리면 대기 시간을 지수적으로 늘리라고 안내한다. 연속으로 걸릴 때마다 두 배로
	// 늘리고 MaxRateLimitBackoff 를 넘지 않는다. 같은 토큰의 요청이 한 번이라도 통과하면 처음부터 센다.
	SecondaryRateLimitBackoff = time.Minute
)

// LimitKind primary(시간당 할당량) 와 secondary(순간 버스트 제한) 를 구분한다.
// 원인 진단과 백오프 전략이 서로 다르기 때문에 뭉뚱그리지 않는다.
type LimitKind string

const (
	LimitPrimary   LimitKind = "primary"
	LimitSecondary LimitKind = "secondary"
)

// RateLimit 응답 헤더에서 읽은 사용량 스냅샷
type RateLimit struct {
	Resource   string
	Limit      int
	Remaining  int
	Reset      time.Time
	Credential string
	Known      bool
}

// RateLimitError rate limit 으로 거절된 요청. 호출자는 RetryAfter 만큼 기다려야 한다.
type RateLimitError struct {
	StatusCode int
	Kind       LimitKind
	Snapshot   RateLimit
	RetryAfter time.Duration

	// Until 다시 시도해도 되는 시각. 메시지에는 남은 시간 대신 이 시각을 쓴다. 남은 시간은 부를 때마다
	// 줄어들어, 같은 제한인데도 status 메시지가 매번 달라지고 그때마다 status 를 다시 쓰게 된다.
	Until time.Time
}

func (e *RateLimitError) Error() string {

	retry := e.RetryAfter.Round(time.Second).String()
	if !e.Until.IsZero() {

		retry = e.Until.UTC().Format(time.RFC3339)
	}

	if e.Snapshot.Known {

		return fmt.Sprintf("%d %s rate limit exhausted (resource=%s limit=%d remaining=%d); retry after %s",
			e.StatusCode, e.Kind, e.Snapshot.Resource, e.Snapshot.Limit, e.Snapshot.Remaining, retry)
	}

	return fmt.Sprintf("%d %s rate limit exhausted; retry after %s", e.StatusCode, e.Kind, retry)
}

// AsRateLimitError 에러 체인에서 RateLimitError 를 꺼낸다.
func AsRateLimitError(err error) (*RateLimitError, bool) {
	var rle *RateLimitError
	if errors.As(err, &rle) {

		return rle, true
	}

	return nil, false
}

// RetryAfterFor rate limit 에러라면 권장 대기 시간을 반환한다.
func RetryAfterFor(err error) (time.Duration, bool) {
	if rle, ok := AsRateLimitError(err); ok {

		return rle.RetryAfter, true
	}

	return 0, false
}

// parseRateLimit X-RateLimit-* 헤더를 해석한다.
func parseRateLimit(h http.Header) RateLimit {

	out := RateLimit{Resource: strings.TrimSpace(h.Get("X-RateLimit-Resource"))}
	if out.Resource == "" {

		out.Resource = "core"
	}

	remaining := strings.TrimSpace(h.Get("X-RateLimit-Remaining"))
	if remaining == "" {

		return out
	}

	n, err := strconv.Atoi(remaining)
	if err != nil {

		return out
	}

	out.Remaining = n
	out.Known = true

	if v, err := strconv.Atoi(strings.TrimSpace(h.Get("X-RateLimit-Limit"))); err == nil {

		out.Limit = v
	}

	if v, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64); err == nil && v > 0 {

		out.Reset = time.Unix(v, 0)
	}

	return out
}

// retryAfterFrom GitHub 의 안내("Handling rate limit errors") 순서를 따른다.
//  1. Retry-After(초) 헤더가 있으면 그만큼.
//  2. secondary 면 SecondaryRateLimitBackoff 부터 연속 횟수(streak, 1 부터)만큼 두 배씩. secondary 응답에도
//     X-RateLimit-Reset 이 오지만 그것은 primary 할당량의 리셋 시각이라 secondary 와 상관이 없다. 그 시각이
//     몇 초 뒤면 같은 토큰이 곧바로 다시 걸리고, 한 시간 뒤면 쓸데없이 오래 기다린다.
//  3. primary 면 리셋 시각까지.
func retryAfterFrom(h http.Header, snap RateLimit, kind LimitKind, streak int, now time.Time) time.Duration {
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {

			return clampBackoff(time.Duration(secs) * time.Second)
		}
	}

	if kind == LimitSecondary {

		return secondaryBackoff(streak)
	}

	if !snap.Reset.IsZero() {

		return clampBackoff(snap.Reset.Sub(now))
	}

	return FallbackRateLimitBackoff
}

// secondaryBackoff streak 번째 연속 secondary rate limit 의 대기 시간.
func secondaryBackoff(streak int) time.Duration {

	d := SecondaryRateLimitBackoff
	for i := 1; i < streak && d < MaxRateLimitBackoff; i++ {
		d *= 2
	}

	return clampBackoff(d)
}

func clampBackoff(d time.Duration) time.Duration {
	if d < MinRateLimitBackoff {

		return MinRateLimitBackoff
	}

	if d > MaxRateLimitBackoff {

		return MaxRateLimitBackoff
	}

	return d
}

// isRateLimited 403/429 가 권한 문제인지 rate limit 인지 판별한다.
// 403 은 둘 다에 쓰이므로 remaining==0 또는 secondary 안내 문구로 구분해야 한다.
func isRateLimited(status int, h http.Header, snap RateLimit, body []byte) (LimitKind, bool) {
	if status == http.StatusTooManyRequests {
		if snap.Known && snap.Remaining == 0 {

			return LimitPrimary, true
		}

		return LimitSecondary, true
	}

	if status != http.StatusForbidden {

		return "", false
	}

	if snap.Known && snap.Remaining == 0 {

		return LimitPrimary, true
	}

	if strings.TrimSpace(h.Get("Retry-After")) != "" {

		return LimitSecondary, true
	}

	if strings.Contains(strings.ToLower(string(body)), "secondary rate limit") {

		return LimitSecondary, true
	}

	return "", false
}

// observeRequestStatus 논리적인 요청 하나의 최종 상태 코드를 센다. do 가 부른다.
func observeRequestStatus(kind string, status int) {

	ovmetrics.RequestsTotal.WithLabelValues(kind, strconv.Itoa(status)).Inc()
}

// observeUsage 모든 응답에서 사용량 헤더를 메트릭으로 내보낸다. metricsTransport 가 부른다.
// cred 는 토큰 지문의 라벨(tokenFingerprint.label)이다.
func observeUsage(cred string, resp *http.Response) {

	snap := parseRateLimit(resp.Header)
	if !snap.Known {

		return
	}

	ovmetrics.RateLimitRemaining.WithLabelValues(snap.Resource, cred).Set(float64(snap.Remaining))

	if snap.Limit > 0 {

		ovmetrics.RateLimitTotal.WithLabelValues(snap.Resource, cred).Set(float64(snap.Limit))
	}

	if !snap.Reset.IsZero() {

		ovmetrics.RateLimitResetSeconds.WithLabelValues(snap.Resource, cred).Set(float64(snap.Reset.Unix()))
	}
}

// rateLimitErrorFrom 403/429 응답을 rate limit 에러로 변환한다.
// rate limit 이 아니면 (nil, false) 를 반환한다. 호출 전에 바디를 peek 해서 넘겨야 한다.
// streak 이 응답이 secondary 라면 같은 토큰이 연속으로 secondary 에 걸린 횟수(이번 포함)다.
func rateLimitErrorFrom(kind string, resp *http.Response, body []byte, streak int, now time.Time) (*RateLimitError, bool) {

	snap := parseRateLimit(resp.Header)

	limitKind, limited := isRateLimited(resp.StatusCode, resp.Header, snap, body)
	if !limited {

		return nil, false
	}

	ovmetrics.RateLimitedTotal.WithLabelValues(kind).Inc()

	retryAfter := retryAfterFrom(resp.Header, snap, limitKind, streak, now)

	return &RateLimitError{
		StatusCode: resp.StatusCode,
		Kind:       limitKind,
		Snapshot:   snap,
		RetryAfter: retryAfter,
		Until:      now.Add(retryAfter).Truncate(time.Second),
	}, true
}
