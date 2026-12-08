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
	"time"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/redirect"
)

// Fetcher 와 AccessChecker 는 같은 apiClient 로 GitHub 를 부른다.
//
//	apiClient.do(TokenGate: 보내기 전 확인, 최종 응답 판단) → http.Client(같은 origin 리다이렉트만) →
//	authTransport(헤더) → 호출자가 준 Transport
//
// 헤더 설정, 토큰별 rate limit 차단/기억, 사용량 메트릭, 403/429 의 rate limit 판별이 여기 한 곳에만 있다.
// 클라이언트는 newRequest 로 요청을 만들고 apiClient.do 로 보낸 뒤, 성공이 아닌 응답은 responseError 로 분류한다.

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

// build 기본값을 채우고 GitHub API 클라이언트를 만든다. 게이트를 비우면 실제 시계를 쓰는 전용 게이트를 만든다.
func (o apiClientOptions) build() (baseURL string, api apiClient) {

	baseURL = strings.TrimRight(strings.TrimSpace(o.BaseURL), "/")
	if baseURL == "" {

		baseURL = DefaultBaseURL
	}

	hc := o.HTTPClient
	if hc == nil {

		hc = &http.Client{Timeout: o.Timeout}
	}

	ua := o.UserAgent
	if ua == "" {

		ua = DefaultUserAgent
	}

	gate := o.TokenGate
	if gate == nil {

		gate = NewTokenGate(nil)
	}

	return baseURL, newAPIClient(hc, baseURL, ua, gate)
}

// newAPIClient hc 를 복사해 Transport 를 authTransport 로 감싼다. 호출자의 클라이언트는 바꾸지 않는다.
//
// 리다이렉트는 API 와 같은 origin 으로 가는 것만 따라간다(redirect.SameOrigin). GitHub API 의 리다이렉트(이름이
// 바뀌거나 옮겨진 저장소)는 같은 origin 이다. 다른 곳으로 가는 리다이렉트를 따라가면 토큰은 떼더라도 그 응답
// 본문이 GitHub 의 응답인 것처럼 ConfigMap/Secret 에 들어간다. 따라가지 않은 3xx 는 responseError 가 확정적인
// 거절로 분류한다.
func newAPIClient(hc *http.Client, baseURL, userAgent string, gate *TokenGate) apiClient {

	base := hc.Transport
	if base == nil {

		base = http.DefaultTransport
	}

	origin := ""
	if u, err := url.Parse(baseURL); err == nil && u.Host != "" {

		origin = redirect.Origin(u)
	}

	c := redirect.SameOrigin(hc, origin)
	c.Transport = &authTransport{origin: origin, userAgent: userAgent, next: base}

	return apiClient{hc: c, gate: gate}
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

// errTooLarge 기본 미디어 타입으로 1MB 를 넘는 파일을 요청하면 GitHub 는 403 과 code "too_large" 를 돌려준다.
// 권한 문제로 보고하면 원인을 찾기 어렵다. 파일 내용을 받는 요청에서만 확인한다(Fetcher.doJSON).
var errTooLarge = errors.New("file is larger than 1MB: GitHub's contents API does not return it inline, and a ConfigMap or Secret cannot exceed 1MiB")

// isTooLarge 403 바디가 too_large 인지. 읽은 바디는 되돌려 놓는다.
func isTooLarge(resp *http.Response) bool {

	return bytes.Contains(peekBody(resp, maxErrorBodyBytes), []byte("too_large"))
}

// responseError 성공이 아닌 응답을 분류한다. Fetcher 와 AccessChecker 가 공유하는 단일 분류기다.
//
// rate limit 인 403/429 는 apiClient.do 가 이미 RateLimitError 로 바꿨으므로 여기 오는 403 은 권한 문제다.
// 일시적인 상태 코드(apierr.TemporaryStatus: 408, 429, 5xx)는 일시적 실패(apierr.Error, Temporary)다. 따라가지 않은 리다이렉트(다른 origin 이거나 너무 많은
// 리다이렉트)도 거절로 다룬다. 그 밖의 코드(401, 403, 404, 400, 410, 422, 451 등)는 같은 요청을 다시 보내도 결과가 같으므로 확정적인 거절(AccessDeniedError)이고, 404 는
// errors.Is(err, errNotFound) 로도 알 수 있다.
func responseError(resp *http.Response) error {

	switch code := resp.StatusCode; {
	case code == http.StatusUnauthorized:
		return unauthorizedError()

	case code == http.StatusForbidden:
		return &AccessDeniedError{StatusCode: code, Message: "403 forbidden: token lacks access to the resource"}

	case code == http.StatusNotFound:
		return &AccessDeniedError{StatusCode: code, Message: errNotFound.Error()}

	case apierr.TemporaryStatus(code):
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
