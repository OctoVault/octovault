package github

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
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

// newAPIClient hc 를 복사해 Transport 를 GitHub 체인으로 감싼다. 호출자의 클라이언트는 바꾸지 않는다.
func newAPIClient(hc *http.Client, baseURL, userAgent string, gate *RateLimitGate) *http.Client {

	base := hc.Transport
	if base == nil {

		base = http.DefaultTransport
	}

	host := ""
	if u, err := url.Parse(baseURL); err == nil {

		host = canonicalHost(u)
	}

	c := *hc
	c.Transport = &authTransport{
		host:      host,
		userAgent: userAgent,
		next: &gateTransport{
			gate: gate,
			next: &metricsTransport{next: base},
		},
	}

	return &c
}

// do 요청을 보낸다. gateTransport 가 rate limit 으로 거절했으면 http.Client 가 씌운 *url.Error 를 벗겨
// RateLimitError 를 그대로 돌려준다. status 메시지에 URL 이 섞이지 않게 하기 위해서다.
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

		return nil, err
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

// canonicalHost 토큰을 보낼 호스트인지 비교하기 위한 형태. 대소문자를 무시하고 scheme 의 기본 포트는 뗀다.
// "ghe.corp:443" 과 "GHE.corp" 는 https 에서 같은 호스트다.
func canonicalHost(u *url.URL) string {

	host := strings.ToLower(u.Hostname())
	port := u.Port()

	if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {

		return host
	}

	return net.JoinHostPort(host, port)
}

// drainAndClose 커넥션 재사용을 위해 남은 바디를 버리고 닫는다.
func drainAndClose(resp *http.Response) {

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
	_ = resp.Body.Close()
}

// authTransport 인증과 공통 헤더를 붙인다.
//
// Authorization 은 API 호스트로 가는 요청에만 붙인다. http.Client 는 다른 호스트로 리다이렉트될 때
// 민감한 헤더를 떼는데, 이 transport 는 리다이렉트된 요청에도 다시 불리므로 직접 확인해야 한다.
// base URL 에서 호스트를 알아내지 못했으면(host == "") 비교할 기준이 없으므로, 처음 보내는 요청에만 붙이고
// 리다이렉트된 요청에는 붙이지 않는다.
type authTransport struct {
	host      string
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
	if t.host == "" {

		return req.Response == nil
	}

	return canonicalHost(req.URL) == t.host
}

// gateTransport 토큰별 rate limit 을 지킨다. 제한 중인 토큰은 요청을 보내지 않고, 403/429 가 rate limit 이면
// 리셋 시각을 기억한 뒤 RateLimitError 로 돌려준다. rate limit 이 아닌 403 은 바디를 되돌려 그대로 넘긴다.
type gateTransport struct {
	gate *RateLimitGate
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

	resp, err := t.next.RoundTrip(req)
	if err != nil {

		return nil, err
	}

	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {

		return resp, nil
	}

	peek, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))

	rle, limited := rateLimitErrorFrom(meta.kind, resp, peek, t.gate.now())
	if !limited {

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

// RateLimitGate 토큰별 rate limit 기억. 거절된 토큰은 리셋 시각까지 GitHub 를 다시 부르지 않는다.
//
// Fetcher 와 AccessChecker 에 같은 값을 넘기면, 한쪽이 받은 제한을 다른 쪽도 지킨다. GitHub 의 한도는
// 토큰 단위이고 OctoVault 는 OctoRepository 의 토큰을 그대로 쓰므로 공유하는 것이 맞다.
type RateLimitGate struct {
	now func() time.Time

	mu      sync.Mutex
	limited map[tokenFingerprint]limitRecord
}

type limitRecord struct {
	err   *RateLimitError
	until time.Time
}

// NewRateLimitGate now 가 nil 이면 time.Now 를 쓴다.
func NewRateLimitGate(now func() time.Time) *RateLimitGate {
	if now == nil {

		now = time.Now
	}

	return &RateLimitGate{now: now, limited: map[tokenFingerprint]limitRecord{}}
}

// remember 이 토큰은 RetryAfter 가 지날 때까지 다시 부르지 않는다.
func (g *RateLimitGate) remember(fp tokenFingerprint, rle *RateLimitError) {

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
}

// stillLimited 이 토큰이 아직 rate limit 에 걸려 있으면, 요청을 보내지 않고 돌려줄 에러.
// 남은 시간으로 RetryAfter 를 다시 계산한다. 풀렸으면 기록을 지우고 nil.
func (g *RateLimitGate) stillLimited(fp tokenFingerprint) *RateLimitError {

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

// transientStatusError 서버 쪽의 일시적 실패(408, 5xx). 다시 보내면 결과가 달라질 수 있다.
type transientStatusError struct {
	StatusCode int
}

func (e *transientStatusError) Error() string {

	return fmt.Sprintf("%d unexpected", e.StatusCode)
}

// responseError 성공이 아닌 응답을 분류한다. Fetcher 와 AccessChecker 가 공유하는 단일 분류기다.
//
// rate limit 인 403/429 는 gateTransport 가 이미 RateLimitError 로 바꿨으므로 여기 오는 403 은 권한 문제다.
// 408 과 5xx 는 일시적 실패(transientStatusError)다. 그 밖의 코드(401, 403, 404, 400, 410, 422, 451, 따라가지
// 않은 3xx 등)는 같은 요청을 다시 보내도 결과가 같으므로 확정적인 거절(AccessDeniedError)이고, 404 는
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
		return &transientStatusError{StatusCode: code}

	default:
		return &AccessDeniedError{StatusCode: code, Message: fmt.Sprintf("%d unexpected: GitHub rejected the request", code)}
	}
}
