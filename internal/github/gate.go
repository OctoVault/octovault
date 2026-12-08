package github

import (
	"bytes"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/octovault/octovault/internal/apierr"
	ovmetrics "github.com/octovault/octovault/internal/metrics"
)

// apiClient GitHub API 를 부르는 클라이언트. 토큰별 판단(TokenGate)은 논리적인 요청 하나에 대해 한 번, 보내기
// 전(admit)과 최종 응답(observe)에서만 한다.
//
// 이 판단을 RoundTripper 에 두지 않는다. RoundTripper 는 리다이렉트 hop 마다 다시 불리고, 응답을 받았으면
// err == nil 을 돌려줘야 한다(net/http 의 계약). hop 마다 판단하면 같은 요청의 응답을 여러 번 세고, 403 을
// 에러로 바꾸려면 계약을 어겨야 한다.
type apiClient struct {
	hc   *http.Client
	gate *TokenGate
}

// do 요청을 보낸다.
//   - 이 토큰이 rate limit 이나 401 로 기억돼 있으면 보내지 않고 RateLimitError / AccessDeniedError 를 돌려준다.
//   - 응답을 받지 못한 실패는 일시적 실패(apierr.Transport)다. *url.Error 는 URL 과 접속한 주소를 담아 시도마다
//     문구가 다르므로 요약만 status 로 간다.
//   - 403/429 가 rate limit 이면 응답을 닫고 RateLimitError 를 돌려준다. 그 밖의 응답은 그대로 돌려준다(rate limit
//     이 아닌 403 은 바디를 되돌려 둔다).
//
// 요청 수 메트릭은 최종 응답의 상태 코드로 요청마다 한 번 센다. 보내지 않고 거절한 요청은 따로 센다.
func (c apiClient) do(req *http.Request) (*http.Response, error) {

	meta, _ := metaOf(req)

	if err := c.gate.admit(&meta); err != nil {

		return nil, err
	}

	resp, err := c.hc.Do(req)
	if err != nil {

		return nil, apierr.Transport(err)
	}

	observeRequestStatus(meta.kind, resp.StatusCode)

	var peek []byte
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {

		peek = peekBody(resp, maxErrorBodyBytes)
	}

	if rle := c.gate.observe(meta, resp, peek); rle != nil {

		drainAndClose(resp)
		return nil, rle
	}

	return resp, nil
}

// peekBody 바디의 앞 n 바이트를 읽고, 바디는 처음부터 다시 읽을 수 있게 되돌려 둔다.
func peekBody(resp *http.Response, n int64) []byte {

	peek, _ := io.ReadAll(io.LimitReader(resp.Body, n))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(peek), resp.Body), resp.Body}

	return peek
}

// TokenGate 토큰별로 GitHub 가 알려준 것을 기억한다. 기억하는 동안 그 토큰으로는 GitHub 를 부르지 않는다.
//   - rate limit: 리셋 시각(또는 Retry-After)까지.
//   - 401(토큰이 유효하지 않음): RejectedTokenTTL 동안. 401 은 요청한 자원이 아니라 토큰에 대한 판정이다.
//     기억하지 않으면 OctoRepository 가 AccessDenied 를 보고한 뒤에도, 그 토큰을 쓰는 OctoVault 마다 poll 마다
//     401 을 다시 받는다. GitHub 는 인증 실패가 반복되면 일시적으로 막을 수 있다고 안내한다.
//   - 사용량(X-RateLimit-*): 메트릭으로 내보낸다(Collect).
//
// Fetcher 와 AccessChecker 에 같은 값을 넘기면 한쪽이 알게 된 것을 다른 쪽도 따른다. GitHub 의 한도와 인증은
// 토큰 단위이고 OctoVault 는 OctoRepository 의 토큰을 그대로 쓰므로 공유하는 것이 맞다. Secret 의 토큰을 바꾸면
// 지문이 달라지므로 새 토큰은 바로 쓰인다.
//
// 토큰 하나의 상태는 한 레코드에 두고 한 lock 안에서 읽고 바꾼다. 판단("이 응답이 새 대기 구간을 여는가")이
// 여러 잠금 구간에 나뉘면 동시에 받은 응답들이 서로의 결과를 모른 채 각자 판단한다.
type TokenGate struct {
	now func() time.Time

	mu     sync.Mutex
	tokens map[tokenFingerprint]*tokenState
}

// tokenState 토큰 하나에 대해 GitHub 가 알려준 것.
type tokenState struct {
	// limit, limitUntil 지금 대기 중인 rate limit. limitUntil 이 지나면 풀린다.
	limit      *RateLimitError
	limitUntil time.Time

	// limitOpened 마지막으로 대기 구간을 연 시각.
	limitOpened time.Time

	// streak 연속해서 연 secondary rate limit 대기 구간의 수. 대기 시간을 지수적으로 늘리는 데 쓴다. 마지막 대기
	// 구간이 열린 뒤에 허용한 요청이 통과해야 지운다.
	streak int

	// rejectedUntil 401 을 받은 토큰을 다시 보내지 않는 시각.
	rejectedUntil time.Time

	// usage 자원(core, search 등)별 마지막 사용량.
	usage map[string]RateLimit

	// lastSeen 이 토큰의 응답을 마지막으로 받은 시각.
	lastSeen time.Time
}

const (
	// RejectedTokenTTL 401 을 받은 토큰을 다시 쓰지 않는 기간. AccessChecker 가 거절을 캐시하는 기간과 같다.
	RejectedTokenTTL = DefaultAccessNegativeTTL

	// usageWindow GitHub 의 rate limit 창. 리셋 시각을 모르는 사용량은 마지막으로 받은 뒤 이만큼만 내보낸다.
	usageWindow = time.Hour

	// idleTokenTTL 응답을 받지 않은 지 이만큼 지났고 대기 중인 것도 없는 토큰은 잊는다. 사용량은 usageWindow
	// 가 지나면 이미 낡았으므로 그보다 길게 둔다.
	idleTokenTTL = 2 * usageWindow
)

// NewTokenGate now 가 nil 이면 time.Now 를 쓴다.
func NewTokenGate(now func() time.Time) *TokenGate {
	if now == nil {

		now = time.Now
	}

	return &TokenGate{now: now, tokens: map[tokenFingerprint]*tokenState{}}
}

// unauthorizedError 401 의 분류. 실제 401 응답(responseError)과 기억한 401(admit)이 같은 값을 쓴다.
func unauthorizedError() *AccessDeniedError {

	return &AccessDeniedError{StatusCode: http.StatusUnauthorized, Message: "401 unauthorized: invalid token or scope"}
}

// admit 요청을 보내도 되는지. 막혀 있으면 보내지 않고 돌려줄 에러. rate limit 의 RetryAfter 는 남은 시간이다.
// 허용한 시각은 meta.admittedAt 에 적는다(observe 가 응답이 어느 대기 구간 뒤의 것인지 가린다).
func (g *TokenGate) admit(meta *requestMeta) error {

	now := g.now()
	meta.admittedAt = now

	g.mu.Lock()
	defer g.mu.Unlock()

	st := g.tokens[meta.fp]
	if st == nil {

		return nil
	}

	reason, err := st.refusal(now)
	if err != nil {

		ovmetrics.RequestsSuppressedTotal.WithLabelValues(meta.kind, reason).Inc()
	}

	return err
}

// blocks 지금 fp 로 보내면 admit 이 거절하는지. 상태를 바꾸거나 세지 않는 읽기 전용 조회다. 이 토큰에 대해
// 기억한 결과(캐시)를 쓰기 전에 그 결과가 게이트의 판단과 어긋나지 않는지 확인하는 데 쓴다.
func (g *TokenGate) blocks(fp tokenFingerprint) bool {

	now := g.now()

	g.mu.Lock()
	defer g.mu.Unlock()

	st := g.tokens[fp]
	if st == nil {

		return false
	}

	_, err := st.refusal(now)

	return err != nil
}

// refusal 이 토큰으로 지금 보내면 안 되는 이유(suppressed 메트릭의 reason)와 돌려줄 에러. 보내도 되면 nil.
func (st *tokenState) refusal(now time.Time) (string, error) {
	if rle := st.activeLimit(now); rle != nil {

		return "rate_limited", rle
	}

	if st.rejectedUntil.After(now) {

		return "rejected_token", unauthorizedError()
	}

	return "", nil
}

// observe 최종 응답에서 이 토큰에 대해 알게 된 것을 기억한다. 응답이 rate limit 이면 호출자에게 돌려줄 에러.
// peek 는 403/429 응답 바디의 앞부분이다(secondary rate limit 안내 문구를 찾는다).
//
// 같은 토큰의 요청 여럿이 동시에 나가 있다가 함께 rate limit 을 받으면, 첫 응답이 대기 구간을 열고 나머지는
// 그 구간을 그대로 쓴다. 응답마다 연속 횟수를 올리면 한 번의 버스트로 대기 시간이 곧바로 상한(1시간)까지
// 늘어난다. GitHub 는 최소 1분을 기다리고, 기다린 뒤에도 계속 걸릴 때만 지수적으로 늘리라고 안내한다.
//
// 연속 횟수는 지금 대기 구간이 열린 뒤에 허용한 요청이 통과했을 때만 지운다. 그 전에 나간 요청의 성공은
// "기다린 뒤에는 통과했다"는 뜻이 아니다. 그 응답으로 지우면 버스트가 이어지는 동안에도 대기가 1분에 머문다.
func (g *TokenGate) observe(meta requestMeta, resp *http.Response, peek []byte) *RateLimitError {

	now := g.now()
	snap := parseRateLimit(resp.Header)

	g.mu.Lock()
	defer g.mu.Unlock()

	st := g.touch(meta.fp, now)
	if snap.Known {

		st.usage[snap.Resource] = snap
	}

	// 401 은 이 토큰에 대한 판정이다. 리다이렉트는 같은 origin 으로만 따라가고 그 hop 에도 토큰이 붙으므로
	// (redirect.SameOrigin, authTransport), 최종 응답은 언제나 토큰을 보낸 요청의 응답이다.
	if resp.StatusCode == http.StatusUnauthorized {

		st.rejectedUntil = now.Add(RejectedTokenTTL)
	}

	limitKind, limited := isRateLimited(resp.StatusCode, resp.Header, snap, peek)
	if !limited {
		if meta.admittedAt.After(st.limitOpened) {

			st.streak = 0
		}

		// 성공 응답이 core 할당량을 다 썼다고 알려 주면 다음 요청은 403 을 받는다. 리셋 시각까지 보내지 않는다.
		// GitHub 는 x-ratelimit-reset 전에 다시 보내지 말라고 안내하고, go-github 도 보내기 전에 막는다
		// (checkRateLimitBeforeDo). 이 응답 자체는 성공이므로 그대로 돌려준다. secondary 대기가 아니므로 연속
		// 횟수는 바꾸지 않는다.
		if quotaExhausted(snap, now) && st.activeLimit(now) == nil {

			st.openLimit(http.StatusForbidden, LimitPrimary, snap, clampBackoff(snap.Reset.Sub(now)), now)
		}

		return nil
	}

	ovmetrics.RateLimitedTotal.WithLabelValues(meta.kind).Inc()

	if rle := st.activeLimit(now); rle != nil {

		return rle
	}

	if limitKind == LimitSecondary {

		st.streak++
	}

	st.openLimit(resp.StatusCode, limitKind, snap, retryAfterFrom(resp.Header, snap, limitKind, st.streak, now), now)

	return st.activeLimit(now)
}

// quotaExhausted 응답의 사용량이 core 할당량을 다 썼고 리셋 시각이 아직 오지 않았는지. 이 패키지의 요청(contents,
// commits, 저장소 목록)은 모두 core 를 쓴다. 다른 자원(search 등)의 0 은 그 요청들을 막을 이유가 아니다.
func quotaExhausted(snap RateLimit, now time.Time) bool {

	return snap.Known && snap.Remaining == 0 && snap.Resource == "core" && snap.Reset.After(now)
}

// openLimit 새 대기 구간을 연다. status 는 GitHub 가 이 토큰의 요청에 돌려준(성공 응답에서 할당량을 다 쓴 것을
// 알았으면 돌려줄) 상태 코드다.
func (st *tokenState) openLimit(status int, kind LimitKind, snap RateLimit, retryAfter time.Duration, now time.Time) {

	st.limit = &RateLimitError{
		StatusCode: status,
		Kind:       kind,
		Snapshot:   snap,
		RetryAfter: retryAfter,
		Until:      now.Add(retryAfter).Truncate(time.Second),
	}
	st.limitUntil = now.Add(retryAfter)
	st.limitOpened = now
}

// touch fp 의 상태(없으면 만든다). 새 토큰을 넣을 때 잊어도 되는 토큰을 지워, 다시 쓰이지 않는 토큰(교체된
// Secret)의 기록이 쌓이지 않게 한다.
func (g *TokenGate) touch(fp tokenFingerprint, now time.Time) *tokenState {

	st := g.tokens[fp]
	if st == nil {

		for k, other := range g.tokens {
			if other.idle(now) {

				delete(g.tokens, k)
			}
		}

		st = &tokenState{usage: map[string]RateLimit{}}
		g.tokens[fp] = st
	}

	st.lastSeen = now

	return st
}

// activeLimit 대기 중인 rate limit 을 남은 시간으로 다시 계산한 사본. 풀렸으면 nil.
func (st *tokenState) activeLimit(now time.Time) *RateLimitError {

	remaining := st.limitUntil.Sub(now)
	if st.limit == nil || remaining <= 0 {

		return nil
	}

	fresh := *st.limit
	fresh.RetryAfter = clampBackoff(remaining)

	return &fresh
}

// idle 잊어도 되는지: 오래 응답을 받지 않았고 대기 중인 것도 없다.
func (st *tokenState) idle(now time.Time) bool {

	return now.Sub(st.lastSeen) >= idleTokenTTL && !st.limitUntil.After(now) && !st.rejectedUntil.After(now)
}

// current 사용량이 아직 유효한지. 리셋 시각이 지나면 남은 수는 다시 한도로 돌아가므로 낡은 값이다.
func (st *tokenState) current(snap RateLimit, now time.Time) bool {
	if snap.Reset.IsZero() {

		return now.Sub(st.lastSeen) < usageWindow
	}

	return now.Before(snap.Reset)
}

// Describe prometheus.Collector. 토큰별 사용량 게이지를 내보낸다.
func (g *TokenGate) Describe(ch chan<- *prometheus.Desc) {

	ch <- ovmetrics.RateLimitRemainingDesc
	ch <- ovmetrics.RateLimitTotalDesc
	ch <- ovmetrics.RateLimitResetDesc
	ch <- ovmetrics.RateLimitLabelCollisionsDesc
}

// Collect prometheus.Collector. 수집할 때 기억하는 상태에서 값을 만든다. 리셋 시각이 지난 사용량과 잊은 토큰은
// 내보내지 않는다. 응답마다 GaugeVec 에 값을 넣으면 교체된 토큰의 마지막 값이 영원히 남고(예: remaining=3),
// 그 값으로 건 알림이 더는 쓰지 않는 토큰 때문에 계속 울린다.
//
// credential 라벨은 짧은 지문이라 두 토큰이 같은 라벨을 가질 수 있다(tokenFingerprint.label). Collector 는 같은
// 이름과 라벨의 시계열을 두 번 내보내면 안 된다. 그러면 Registry.Gather 가 실패하고 /metrics 전체가 에러가 된다.
// 그래서 (라벨, 자원)마다 남은 수가 가장 적은 사용량 하나만 내보내고(한도에 가까운 쪽을 가리지 않는다), 가린 수를
// RateLimitLabelCollisionsDesc 로 내보낸다.
func (g *TokenGate) Collect(ch chan<- prometheus.Metric) {

	now := g.now()

	type series struct{ cred, resource string }
	picked := map[series]RateLimit{}
	collisions := 0

	g.mu.Lock()
	for fp, st := range g.tokens {

		cred := fp.label()
		for res, snap := range st.usage {
			if !st.current(snap, now) {

				continue
			}

			key := series{cred: cred, resource: res}
			prev, dup := picked[key]
			if dup {

				collisions++
			}

			if !dup || tighter(snap, prev) {

				picked[key] = snap
			}
		}
	}
	g.mu.Unlock()

	for key, snap := range picked {

		ch <- prometheus.MustNewConstMetric(ovmetrics.RateLimitRemainingDesc, prometheus.GaugeValue, float64(snap.Remaining), key.resource, key.cred)
		if snap.Limit > 0 {

			ch <- prometheus.MustNewConstMetric(ovmetrics.RateLimitTotalDesc, prometheus.GaugeValue, float64(snap.Limit), key.resource, key.cred)
		}
		if !snap.Reset.IsZero() {

			ch <- prometheus.MustNewConstMetric(ovmetrics.RateLimitResetDesc, prometheus.GaugeValue, float64(snap.Reset.Unix()), key.resource, key.cred)
		}
	}

	ch <- prometheus.MustNewConstMetric(ovmetrics.RateLimitLabelCollisionsDesc, prometheus.GaugeValue, float64(collisions))
}

// tighter a 가 b 보다 한도에 가까운지. 남은 수가 적은 쪽, 같으면 리셋이 늦은 쪽이다. 수집할 때마다 map 순서와
// 상관없이 같은 값을 고르도록 순서를 정해 둔다.
func tighter(a, b RateLimit) bool {
	if a.Remaining != b.Remaining {

		return a.Remaining < b.Remaining
	}

	return a.Reset.After(b.Reset)
}
