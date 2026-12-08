package github

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/redirect"
)

// Fetcher 와 AccessChecker 는 같은 http.RoundTripper 체인으로 GitHub 를 부른다.
//
//	authTransport → gateTransport → metricsTransport → 호출자가 준 Transport
//
// 헤더 설정, 토큰별 rate limit 차단/기억, 사용량 메트릭, 403/429 의 rate limit 판별이 여기 한 곳에만 있다.
// 클라이언트는 newRequest 로 요청을 만들고 do 로 보낸 뒤, 성공이 아닌 응답은 responseError 로 분류한다.

// requestMeta 요청 하나의 자격증명과 메트릭 라벨. 요청 컨텍스트로 transport 체인에 전달한다.
type requestMeta struct {
	kind  string
	token string
	fp    tokenFingerprint
}

type requestMetaKey struct{}

// newRequest GitHub API GET 요청을 만든다. 인증/공통 헤더는 authTransport 가 붙인다.
func newRequest(ctx context.Context, rawURL, kind, token string) (*http.Request, error) {

	meta := requestMeta{kind: kind, token: token, fp: fingerprintOf(token)}

	return http.NewRequestWithContext(context.WithValue(ctx, requestMetaKey{}, meta), http.MethodGet, rawURL, nil)
}

func metaOf(req *http.Request) (requestMeta, bool) {

	meta, ok := req.Context().Value(requestMetaKey{}).(requestMeta)

	return meta, ok
}

const (
	// DefaultBaseURL GitHub API 주소. BaseURL 을 비우면 쓴다.
	DefaultBaseURL = "https://api.github.com"

	// DefaultUserAgent UserAgent 를 비우면 쓴다.
	DefaultUserAgent = "octovault-operator"
)

// apiClientOptions Fetcher 와 AccessChecker 가 GitHub API 클라이언트를 만드는 설정. 비운 값의 기본값은
// build 한 곳에서만 채운다.
type apiClientOptions struct {
	BaseURL    string
	HTTPClient *http.Client
	UserAgent  string
	TokenGate  *TokenGate

	// Timeout HTTPClient 가 nil 일 때 만드는 클라이언트의 요청 타임아웃.
	Timeout time.Duration
}

// build 기본값을 채우고, 요청을 GitHub 체인(인증, rate limit 게이트, 지표)으로 감싼 클라이언트를 만든다.
// 게이트를 비우면 실제 시계를 쓰는 전용 게이트를 만들어 돌려준다.
func (o apiClientOptions) build() (baseURL string, hc *http.Client, gate *TokenGate) {

	baseURL = strings.TrimRight(strings.TrimSpace(o.BaseURL), "/")
	if baseURL == "" {

		baseURL = DefaultBaseURL
	}

	hc = o.HTTPClient
	if hc == nil {

		hc = &http.Client{Timeout: o.Timeout}
	}

	ua := o.UserAgent
	if ua == "" {

		ua = DefaultUserAgent
	}

	gate = o.TokenGate
	if gate == nil {

		gate = NewTokenGate(nil)
	}

	return baseURL, newAPIClient(hc, baseURL, ua, gate), gate
}

// newAPIClient hc 를 복사해 Transport 를 GitHub 체인으로 감싼다. 호출자의 클라이언트는 바꾸지 않는다.
//
// 리다이렉트는 API 와 같은 origin 으로 가는 것만 따라간다(redirect.SameOrigin). GitHub API 의 리다이렉트(이름이
// 바뀌거나 옮겨진 저장소)는 같은 origin 이다. 다른 곳으로 가는 리다이렉트를 따라가면 토큰은 떼더라도 그 응답
// 본문이 GitHub 의 응답인 것처럼 ConfigMap/Secret 에 들어간다. 따라가지 않은 3xx 는 responseError 가 확정적인
// 거절로 분류한다.
func newAPIClient(hc *http.Client, baseURL, userAgent string, gate *TokenGate) *http.Client {

	base := hc.Transport
	if base == nil {

		base = http.DefaultTransport
	}

	origin := ""
	if u, err := url.Parse(baseURL); err == nil && u.Host != "" {

		origin = redirect.Origin(u)
	}

	c := redirect.SameOrigin(hc, origin)
	c.Transport = &authTransport{
		origin:    origin,
		userAgent: userAgent,
		next: &gateTransport{
			gate: gate,
			next: &metricsTransport{next: base},
		},
	}

	return c
}

// do 요청을 보낸다. gateTransport 가 rate limit 으로 거절했으면 http.Client 가 씌운 *url.Error 를 벗겨
// RateLimitError 를 그대로 돌려준다. 그 밖에 응답을 받지 못한 실패는 일시적 실패(apierr.Transport)로 돌려준다.
// 어느 쪽이든 status 메시지에 URL 과 주소가 섞이지 않는다.
//
// 요청 수 메트릭은 여기서 논리적인 요청 하나당 한 번, 최종 응답의 상태 코드로 센다. RoundTripper 는
// 리다이렉트마다 다시 불리므로 transport 안에서 세면 따라간 3xx 까지 요청으로 센다. 예외는 rate limit 으로
// 거절된 응답이다. gateTransport 가 에러로 바꿔 여기까지 응답이 오지 않으므로 그 자리에서 센다(그 응답에서
// 요청이 끝나므로 역시 한 번이다). 게이트가 보내지도 않고 거절한 요청은 세지 않는다.
func do(hc *http.Client, req *http.Request) (*http.Response, error) {

	resp, err := hc.Do(req)
	if err != nil {
		if rle, ok := AsRateLimitError(err); ok {

			return nil, rle
		}

		// TokenGate 가 기억한 401 로 보내지 않고 거절했다. 응답을 받은 것과 같게 다룬다.
		var denied *AccessDeniedError
		if errors.As(err, &denied) {

			return nil, denied
		}

		// *url.Error 는 URL 과 접속한 주소를 담아 시도마다 문구가 다르다. 요약만 status 로 가게 한다.
		return nil, apierr.Transport(err)
	}

	observeRequest(req, resp.StatusCode)

	return resp, nil
}

// observeRequest 요청 하나의 최종 상태 코드를 센다.
func observeRequest(req *http.Request, status int) {
	if meta, ok := metaOf(req); ok {

		observeRequestStatus(meta.kind, status)
	}
}

// drainAndClose 커넥션 재사용을 위해 남은 바디를 버리고 닫는다.
func drainAndClose(resp *http.Response) {

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
	_ = resp.Body.Close()
}

// authTransport 인증과 공통 헤더를 붙인다.
//
// Authorization 은 API 와 같은 origin(scheme, 호스트, 포트)으로 가는 요청에만 붙인다. 클라이언트의 리다이렉트
// 정책(redirect.SameOrigin)이 이미 다른 origin 으로는 따라가지 않지만, 토큰을 내보내는 마지막 자리이므로 여기서도
// 확인한다. base URL 에서 origin 을 알아내지 못했으면(origin == "") 비교할 기준이 없으므로 처음 보내는 요청에만
// 붙인다.
type authTransport struct {
	origin    string
	userAgent string
	next      http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	// RoundTripper 는 받은 요청을 바꾸면 안 된다.
	out := req.Clone(req.Context())
	out.Header.Set("Accept", "application/vnd.github+json")
	out.Header.Set("User-Agent", t.userAgent)

	if meta, ok := metaOf(req); ok && t.sendsTokenTo(req) {

		out.Header.Set("Authorization", "Bearer "+meta.token)
	}

	return t.next.RoundTrip(out)
}

// sendsTokenTo req 에 토큰을 붙여도 되는지. req.Response 는 리다이렉트로 만들어진 요청에만 채워진다.
func (t *authTransport) sendsTokenTo(req *http.Request) bool {
	if t.origin == "" {

		return req.Response == nil
	}

	return redirect.Origin(req.URL) == t.origin
}

// gateTransport 토큰별 rate limit 을 지킨다. 제한 중인 토큰은 요청을 보내지 않고, 403/429 가 rate limit 이면
// 리셋 시각을 기억한 뒤 RateLimitError 로 돌려준다. rate limit 이 아닌 403 은 바디를 되돌려 그대로 넘긴다.
type gateTransport struct {
	gate *TokenGate
	next http.RoundTripper
}

func (t *gateTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	meta, ok := metaOf(req)
	if !ok {

		return t.next.RoundTrip(req)
	}

	if rle := t.gate.stillLimited(meta.fp); rle != nil {

		return nil, rle
	}

	if t.gate.stillRejected(meta.fp) {

		return nil, rejectedTokenError()
	}

	resp, err := t.next.RoundTrip(req)
	if err != nil {

		return nil, err
	}

	// 익명 요청(토큰 없음)의 401 은 토큰에 대한 판정이 아니다.
	if resp.StatusCode == http.StatusUnauthorized && meta.token != "" {

		t.gate.rememberRejected(meta.fp)
	}

	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {

		t.gate.resetSecondaryStreak(meta.fp)
		return resp, nil
	}

	peek, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))

	rle, limited := rateLimitErrorFrom(meta.kind, resp, peek, t.gate.secondaryStreak(meta.fp)+1, t.gate.now())
	if !limited {

		t.gate.resetSecondaryStreak(meta.fp)

		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(peek), resp.Body), resp.Body}

		return resp, nil
	}

	drainAndClose(resp)
	observeRequestStatus(meta.kind, resp.StatusCode)
	t.gate.remember(meta.fp, rle)

	return nil, rle
}

// metricsTransport 실제로 받은 모든 응답의 사용량 헤더를 메트릭으로 내보낸다(게이지라 리다이렉트 응답도
// 최신 값으로 덮을 뿐이다). 요청 수는 do 가 논리적인 요청 하나당 한 번 센다.
type metricsTransport struct {
	next http.RoundTripper
}

func (t *metricsTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	resp, err := t.next.RoundTrip(req)
	if err != nil {

		return nil, err
	}

	if meta, ok := metaOf(req); ok {

		observeUsage(meta.fp.label(), resp)
	}

	return resp, nil
}

// TokenGate 토큰별로 GitHub 가 알려준 것을 기억한다. 기억하는 동안 그 토큰으로는 GitHub 를 부르지 않는다.
//   - rate limit: 리셋 시각(또는 Retry-After)까지.
//   - 401(토큰이 유효하지 않음): RejectedTokenTTL 동안. 401 은 요청한 자원이 아니라 토큰에 대한 판정이다.
//     기억하지 않으면 OctoRepository 가 AccessDenied 를 보고한 뒤에도, 그 토큰을 쓰는 OctoVault 마다 poll 마다
//     401 을 다시 받는다. GitHub 는 인증 실패가 반복되면 일시적으로 막을 수 있다고 안내한다.
//
// Fetcher 와 AccessChecker 에 같은 값을 넘기면 한쪽이 알게 된 것을 다른 쪽도 따른다. GitHub 의 한도와 인증은
// 토큰 단위이고 OctoVault 는 OctoRepository 의 토큰을 그대로 쓰므로 공유하는 것이 맞다. Secret 의 토큰을 바꾸면
// 지문이 달라지므로 새 토큰은 바로 쓰인다.
type TokenGate struct {
	now func() time.Time

	mu       sync.Mutex
	limited  map[tokenFingerprint]limitRecord
	rejected map[tokenFingerprint]time.Time

	// streaks 토큰별로 연속해서 받은 secondary rate limit 횟수. 대기 시간을 지수적으로 늘리는 데 쓴다.
	streaks map[tokenFingerprint]int
}

// RejectedTokenTTL 401 을 받은 토큰을 다시 쓰지 않는 기간. AccessChecker 가 거절을 캐시하는 기간과 같다.
const RejectedTokenTTL = DefaultAccessNegativeTTL

// rejectedTokenError 기억한 401 대신 돌려줄 에러. 실제 401 응답과 같은 분류(responseError)다.
func rejectedTokenError() *AccessDeniedError {

	return &AccessDeniedError{StatusCode: http.StatusUnauthorized, Message: "401 unauthorized: invalid token or scope"}
}

// rememberRejected 이 토큰은 RejectedTokenTTL 동안 다시 보내지 않는다.
func (g *TokenGate) rememberRejected(fp tokenFingerprint) {

	now := g.now()

	g.mu.Lock()
	defer g.mu.Unlock()

	for k, until := range g.rejected {
		if !until.After(now) {

			delete(g.rejected, k)
		}
	}

	g.rejected[fp] = now.Add(RejectedTokenTTL)
}

// stillRejected 이 토큰이 최근 401 을 받았는지. 기간이 지났으면 기록을 지운다.
func (g *TokenGate) stillRejected(fp tokenFingerprint) bool {

	g.mu.Lock()
	defer g.mu.Unlock()

	until, ok := g.rejected[fp]
	if ok && !until.After(g.now()) {

		delete(g.rejected, fp)
		return false
	}

	return ok
}

type limitRecord struct {
	err   *RateLimitError
	until time.Time
}

// NewTokenGate now 가 nil 이면 time.Now 를 쓴다.
func NewTokenGate(now func() time.Time) *TokenGate {
	if now == nil {

		now = time.Now
	}

	return &TokenGate{
		now:      now,
		limited:  map[tokenFingerprint]limitRecord{},
		rejected: map[tokenFingerprint]time.Time{},
		streaks:  map[tokenFingerprint]int{},
	}
}

// remember 이 토큰은 RetryAfter 가 지날 때까지 다시 부르지 않는다.
func (g *TokenGate) remember(fp tokenFingerprint, rle *RateLimitError) {

	now := g.now()

	g.mu.Lock()
	defer g.mu.Unlock()

	// 다시 쓰이지 않는 토큰의 기록이 쌓이지 않도록, 새로 넣을 때 이미 풀린 기록을 지운다.
	for k, rec := range g.limited {
		if !rec.until.After(now) {

			delete(g.limited, k)
		}
	}

	g.limited[fp] = limitRecord{err: rle, until: now.Add(rle.RetryAfter)}

	if rle.Kind == LimitSecondary {

		g.streaks[fp]++
	}
}

// secondaryStreak 이 토큰이 연속으로 받은 secondary rate limit 횟수.
func (g *TokenGate) secondaryStreak(fp tokenFingerprint) int {

	g.mu.Lock()
	defer g.mu.Unlock()

	return g.streaks[fp]
}

// resetSecondaryStreak rate limit 이 아닌 응답을 받았다. 다음 secondary 는 처음부터 센다.
func (g *TokenGate) resetSecondaryStreak(fp tokenFingerprint) {

	g.mu.Lock()
	defer g.mu.Unlock()

	delete(g.streaks, fp)
}

// stillLimited 이 토큰이 아직 rate limit 에 걸려 있으면, 요청을 보내지 않고 돌려줄 에러.
// 남은 시간으로 RetryAfter 를 다시 계산한다. 풀렸으면 기록을 지우고 nil.
func (g *TokenGate) stillLimited(fp tokenFingerprint) *RateLimitError {

	g.mu.Lock()
	defer g.mu.Unlock()

	rec, ok := g.limited[fp]
	if !ok {

		return nil
	}

	remaining := rec.until.Sub(g.now())
	if remaining <= 0 {

		delete(g.limited, fp)
		return nil
	}

	fresh := *rec.err
	fresh.RetryAfter = clampBackoff(remaining)

	return &fresh
}

// errTooLarge 기본 미디어 타입으로 1MB 를 넘는 파일을 요청하면 GitHub 는 403 과 code "too_large" 를 돌려준다.
// 권한 문제로 보고하면 원인을 찾기 어렵다. 파일 내용을 받는 요청에서만 확인한다(Fetcher.doJSON).
var errTooLarge = errors.New("file is larger than 1MB: GitHub's contents API does not return it inline, and a ConfigMap or Secret cannot exceed 1MiB")

// isTooLarge 403 바디가 too_large 인지. 읽은 바디는 되돌려 놓는다.
func isTooLarge(resp *http.Response) bool {

	peek, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(peek), resp.Body), resp.Body}

	return bytes.Contains(peek, []byte("too_large"))
}

// responseError 성공이 아닌 응답을 분류한다. Fetcher 와 AccessChecker 가 공유하는 단일 분류기다.
//
// rate limit 인 403/429 는 gateTransport 가 이미 RateLimitError 로 바꿨으므로 여기 오는 403 은 권한 문제다.
// 408 과 5xx 는 일시적 실패(apierr.Error, Temporary)다. 따라가지 않은 리다이렉트(다른 origin 이거나 너무 많은
// 리다이렉트)도 거절로 다룬다. 그 밖의 코드(401, 403, 404, 400, 410, 422, 451 등)는 같은 요청을 다시 보내도 결과가 같으므로 확정적인 거절(AccessDeniedError)이고, 404 는
// errors.Is(err, errNotFound) 로도 알 수 있다.
func responseError(resp *http.Response) error {

	switch code := resp.StatusCode; {
	case code == http.StatusUnauthorized:
		return &AccessDeniedError{StatusCode: code, Message: "401 unauthorized: invalid token or scope"}

	case code == http.StatusForbidden:
		return &AccessDeniedError{StatusCode: code, Message: "403 forbidden: token lacks access to the resource"}

	case code == http.StatusNotFound:
		return &AccessDeniedError{StatusCode: code, Message: errNotFound.Error()}

	case code == http.StatusRequestTimeout || code >= http.StatusInternalServerError:
		return apierr.Temporary(apierr.StatusMessage(code), nil)

	case redirect.IsRedirect(code):
		// Location 은 담지 않는다. 다른 호스트의 주소가 status 메시지에 남지 않게 한다.
		if httpsUpgrade(resp) {

			// http 로 설정한 API 가 같은 호스트의 https 로 보낸다. 설정을 고치면 풀리므로 무엇을 고칠지 알려 준다.
			return &AccessDeniedError{StatusCode: code, Message: fmt.Sprintf(
				"%d redirect not followed: the GitHub API redirects to https on the same host; set GIT_API_URL to https", code)}
		}

		return &AccessDeniedError{StatusCode: code,
			Message: fmt.Sprintf("%d redirect not followed: only redirects within the GitHub API origin are followed", code)}

	default:
		return &AccessDeniedError{StatusCode: code, Message: fmt.Sprintf("%d unexpected: GitHub rejected the request", code)}
	}
}

// httpsUpgrade resp 가 http 요청을 같은 호스트의 https 로 보내는 리다이렉트인지.
func httpsUpgrade(resp *http.Response) bool {

	if resp.Request == nil || resp.Request.URL == nil || resp.Request.URL.Scheme != "http" {

		return false
	}

	loc, err := resp.Location()
	if err != nil {

		return false
	}

	return loc.Scheme == "https" && strings.EqualFold(loc.Hostname(), resp.Request.URL.Hostname())
}
