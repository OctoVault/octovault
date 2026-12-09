package github

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/httpbody"
	"github.com/octovault/octovault/internal/redirect"
)

// Fetcher 와 AccessChecker 는 같은 apiClient 로 GitHub 를 부른다.
//
//	apiClient.do(TokenGate: 보내기 전 확인과 토큰별 동시 요청 자리, 최종 응답 판단) →
//	http.Client(같은 origin 리다이렉트만) → authTransport(헤더) → 호출자가 준 Transport
//
// 헤더 설정, 토큰별 rate limit 차단/기억, 토큰별 동시 요청 수 제한, 사용량 메트릭, 403/429 의 rate limit 판별이 여기 한 곳에만 있다.
// 클라이언트는 newRequest 로 요청을 만들고 apiClient.do 로 보낸 뒤, 성공이 아닌 응답은 responseError 로 분류한다.

// requestMeta 요청 하나의 자격증명과 메트릭 라벨. 요청 컨텍스트로 transport 체인에 전달한다.
type requestMeta struct {
	kind  string
	token string
	fp    tokenFingerprint

	// admittedAt TokenGate 가 이 요청을 보내도 된다고 허용한 시각(admit). 응답이 지금 대기 구간이 열린 뒤에 보낸
	// 요청의 것인지 가리는 데 쓴다.
	admittedAt time.Time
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

// DefaultUserAgent UserAgent 를 비우면 쓴다.
const DefaultUserAgent = "octovault-operator"

// DefaultBaseURL GitHub API 주소(https://api.github.com). BaseURL 을 비우면 쓴다. 호출자가 바꿔도 다른 곳에
// 영향이 없게 부를 때마다 새 값을 돌려준다.
func DefaultBaseURL() *url.URL {

	return &url.URL{Scheme: "https", Host: "api.github.com"}
}

// apiClientOptions Fetcher 와 AccessChecker 가 GitHub API 클라이언트를 만드는 설정. 비운 값의 기본값은
// build 한 곳에서만 채운다.
type apiClientOptions struct {
	BaseURL    *url.URL
	HTTPClient *http.Client
	UserAgent  string
	TokenGate  *TokenGate

	// Timeout 요청 하나에 허용하는 시간(apiClient.do). HTTPClient 를 넘겨도 걸린다.
	Timeout time.Duration
}

// build 기본값을 채우고 GitHub API 클라이언트를 만든다. 게이트를 비우면 실제 시계를 쓰는 전용 게이트를 만든다.
func (o apiClientOptions) build() apiClient {

	base := o.BaseURL
	if base == nil {

		base = DefaultBaseURL()
	}

	hc := o.HTTPClient
	if hc == nil {

		hc = &http.Client{}
	}

	ua := o.UserAgent
	if ua == "" {

		ua = DefaultUserAgent
	}

	gate := o.TokenGate
	if gate == nil {

		gate = NewTokenGate(nil)
	}

	return newAPIClient(hc, base, ua, gate, o.Timeout)
}

// newAPIClient hc 를 복사해 Transport 를 authTransport 로 감싼다. 호출자의 클라이언트는 바꾸지 않는다.
//
// 리다이렉트는 API 와 같은 origin 으로 가는 것만 따라간다(redirect.SameOrigin). GitHub API 의 리다이렉트(이름이
// 바뀌거나 옮겨진 저장소)는 같은 origin 이다. 따라간 끝의 응답이 어느 owner 의 저장소 것인지는 Fetcher 가 응답에서
// 확인한다(contentRequest.checkOwner). 다른 곳으로 가는 리다이렉트를 따라가면 토큰은 떼더라도 그 응답
// 본문이 GitHub 의 응답인 것처럼 ConfigMap/Secret 에 들어간다. 따라가지 않은 3xx 는 responseError 가 확정적인
// 거절로 분류한다.
//
// base 는 host 가 있는 절대 URL 이다. 설정에서 오는 값은 config.Load 가 시작할 때 검사한다(GIT_API_URL).
func newAPIClient(hc *http.Client, base *url.URL, userAgent string, gate *TokenGate, timeout time.Duration) apiClient {

	next := hc.Transport
	if next == nil {

		next = http.DefaultTransport
	}

	origin := redirect.Origin(base)
	c := redirect.SameOrigin(hc, origin)
	c.Transport = &authTransport{origin: origin, userAgent: userAgent, next: next}

	return apiClient{hc: c, gate: gate, timeout: timeout, base: strings.TrimRight(base.String(), "/")}
}

// url API 경로 p(/ 로 시작한다)의 전체 주소.
func (c apiClient) url(p string) string {

	return c.base + p
}

// authTransport 인증과 공통 헤더를 붙인다.
//
// Authorization 은 API 와 같은 origin(scheme, 호스트, 포트)으로 가는 요청에만 붙인다. 클라이언트의 리다이렉트
// 정책(redirect.SameOrigin)이 이미 다른 origin 으로는 따라가지 않지만, 토큰을 내보내는 마지막 자리이므로 여기서도
// 확인한다.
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

	resp, err := t.next.RoundTrip(out)
	if err != nil {

		return nil, err
	}

	// resp.Request 는 이 응답을 받은 요청이다. http.Client 는 이 필드를 채우지 않고 Transport 에 맡기는데, 호출자가 준
	// Transport 는 채우지 않을 수 있고, http.Transport 는 토큰을 붙인 사본(out)을 적는다. http.Client 가 보낸 요청으로
	// 적는다. 리다이렉트 사슬(Request.Response)과 리다이렉트에서 뗀 조건부 헤더가 그대로 남아, 304 가 어느 요청의
	// 답인지(answersCondition)와 리다이렉트 루프(redirect.Exhausted)를 이것으로 판단한다.
	resp.Request = req

	return resp, nil
}

// sendsTokenTo req 에 토큰을 붙여도 되는지.
func (t *authTransport) sendsTokenTo(req *http.Request) bool {

	return redirect.Origin(req.URL) == t.origin
}

// requiresSSO 403 이 SAML SSO 를 강제하는 조직에서 SSO 승인을 받지 않은 토큰 때문인지. GitHub 은 이때
// X-GitHub-SSO: required; url=<승인 URL> 을 보낸다(REST API "Authenticating to the REST API" 문서). URL 은 한 시간 뒤
// 만료되고 요청마다 다르므로 status 메시지에 넣지 않는다.
func requiresSSO(h http.Header) bool {

	v := strings.TrimSpace(h.Get("X-GitHub-SSO"))

	return strings.HasPrefix(strings.ToLower(v), "required")
}

// errTooLarge 기본 미디어 타입으로 1MB 를 넘는 파일을 요청하면 GitHub 는 403 과 code "too_large" 를 돌려준다.
// 권한 문제로 보고하면 원인을 찾기 어렵다. 파일 내용을 받는 요청에서만 확인한다(request).
var errTooLarge = errors.New("file is larger than 1MB: GitHub's contents API does not return it inline, and a " +
	"ConfigMap or Secret cannot exceed 1MiB")

// isTooLarge 403 바디가 too_large 인지. 읽은 바디는 되돌려 놓는다.
func isTooLarge(resp *http.Response) bool {

	return bytes.Contains(peekBody(resp, httpbody.MaxErrorBytes), []byte("too_large"))
}

// responseError 성공이 아닌 응답을 분류한다. Fetcher 와 AccessChecker 가 공유하는 단일 분류기다.
//
// rate limit 인 403/429 는 apiClient.do 가 이미 RateLimitError 로 바꿨으므로 여기 오는 403 은 권한 문제다.
// 일시적인 상태 코드(apierr.TemporaryStatus: 408, 429, 5xx)는 일시적 실패(apierr.Error, Temporary)다.
// 따라가지 않은 리다이렉트(다른 origin 이거나 너무 많은 리다이렉트)도 거절로 다룬다. 그 밖의 코드(401, 403, 404,
// 400, 410, 422, 451 등)는 같은 요청을 다시 보내도 결과가 같으므로 확정적인 거절(AccessDeniedError)이고, 404 는
// errors.Is(err, errNotFound) 로도 알 수 있다.
func responseError(resp *http.Response) error {

	switch code := resp.StatusCode; {
	case code == http.StatusUnauthorized:
		return unauthorizedError()

	case code == http.StatusForbidden:
		if requiresSSO(resp.Header) {

			return &AccessDeniedError{StatusCode: code, Message: "403 forbidden: the organization enforces SAML SSO " +
				"and the token is not authorized for it; authorize the token for the organization"}
		}

		return &AccessDeniedError{StatusCode: code, Message: "403 forbidden: token lacks access to the resource"}

	case code == http.StatusNotFound:
		return &AccessDeniedError{StatusCode: code, Message: errNotFound.Error()}

	case apierr.TemporaryStatus(code):
		return apierr.Temporary(apierr.StatusMessage(code), nil)

	case redirect.IsRedirect(code):
		// Location 은 담지 않는다. 다른 호스트의 주소가 status 메시지에 남지 않게 한다.
		if redirect.Exhausted(resp) {

			// 같은 origin 안에서 끝나지 않는 리다이렉트. 다른 origin 으로 가는 리다이렉트와 고칠 곳이 다르다.
			return &AccessDeniedError{StatusCode: code, Message: fmt.Sprintf(
				"%d redirect not followed: stopped after %d requests in a redirect loop", code, redirect.MaxRequests)}
		}

		return &AccessDeniedError{StatusCode: code,
			Message: fmt.Sprintf("%d redirect not followed: only redirects within the GitHub API origin are followed", code)}

	default:
		return &AccessDeniedError{StatusCode: code, Message: fmt.Sprintf("%d unexpected: GitHub rejected the request", code)}
	}
}

// positiveOr v 가 0 보다 크면 v, 아니면 def. 옵션의 0 이하 값은 기본값을 뜻한다.
func positiveOr[T ~int | ~int64](v, def T) T {
	if v > 0 {

		return v
	}

	return def
}
