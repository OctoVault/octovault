package github

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/httpbody"
	ovmetrics "github.com/octovault/octovault/internal/metrics"

	"github.com/octovault/octovault/internal/apierr"
	"github.com/octovault/octovault/internal/redirect"
)

// Fetcher 와 AccessChecker 가 TokenGate 를 공유하면, 한쪽이 받은 rate limit 을 다른 쪽도 지켜
// 리셋 전에는 같은 토큰으로 요청을 보내지 않는다. 다른 토큰은 막지 않는다.
func TestTokenGate_SharedBetweenFetcherAndChecker(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") == "Bearer limited" {

			resp := jsonResp(http.StatusForbidden, map[string]string{"message": "API rate limit exceeded"})
			resp.Header.Set("X-RateLimit-Remaining", "0")
			resp.Header.Set("X-RateLimit-Reset", strconv.FormatInt(now.Add(10*time.Minute).Unix(), 10))

			return resp, nil
		}

		return jsonResp(http.StatusOK, []any{}), nil
	}

	gate := NewTokenGate(clock)
	hc := &http.Client{Transport: stub}

	f := NewFetcher(Options{HTTPClient: hc, TokenGate: gate})
	c := NewAccessChecker(AccessOptions{HTTPClient: hc, TokenGate: gate})

	_, _, err := f.Fetch(ctx, mustContentRef(t,
		ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml", Ref: ""}), "limited")
	_, limited := errors.AsType[*RateLimitError](err)
	require.True(t, limited)
	require.Len(t, stub.requests, 1)

	now = now.Add(4 * time.Minute)

	err = checkErr(c.CheckAccess(ctx, "github.com/acme", "limited"))
	retryAfter, limited := RetryAfterFor(err)
	require.True(t, limited)
	require.Equal(t, 6*time.Minute, retryAfter, "RetryAfter 는 남은 시간이어야 한다")
	_, transient := errors.AsType[*AccessCheckError](err)
	require.False(t, transient, "게이트의 거절은 전송 실패가 아니라 rate limit 이다")
	require.Len(t, stub.requests, 1, "검증기도 리셋 전에는 요청을 보내지 않아야 한다")

	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "other")))
	require.Len(t, stub.requests, 2, "다른 토큰은 막지 않는다")
}

// 체인은 호출자의 http.Client 를 바꾸지 않고, 공통 헤더를 붙인다.
func TestAPIClient_SetsHeadersWithoutMutatingCallerClient(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusOK, []any{}), nil
	}

	hc := &http.Client{Transport: stub}
	c := NewAccessChecker(AccessOptions{HTTPClient: hc, UserAgent: "ua-test"})

	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "tok")))
	require.Same(t, stub, hc.Transport, "호출자의 Transport 를 갈아끼우면 안 된다")

	require.Len(t, stub.requests, 1)
	got := stub.requests[0]
	require.Equal(t, "Bearer tok", got.Header.Get("Authorization"))
	require.Equal(t, "application/vnd.github+json", got.Header.Get("Accept"))
	require.Equal(t, "ua-test", got.Header.Get("User-Agent"))
}

// authTransport 는 토큰을 내보내는 마지막 자리다. 클라이언트의 리다이렉트 정책이 바뀌더라도 다른 origin 으로
// 가는 요청에는 토큰을 붙이지 않는다.
func TestAuthTransport_DoesNotSendTokenToOtherOrigins(t *testing.T) {

	stub := &stubRT{t: t}
	stub.handler = func(*http.Request) (*http.Response, error) { return jsonResp(http.StatusOK, nil), nil }
	at := &authTransport{origin: "https://api.github.com", userAgent: "ua", next: stub}

	for _, target := range []string{"https://elsewhere.example/x", "http://api.github.com/x",
		"https://api.github.com:8443/x"} {

		req, err := newRequest(context.Background(), target, "contents", "secret-token")
		require.NoError(t, err)

		resp, err := at.RoundTrip(req)
		require.NoError(t, err)
		httpbody.DrainAndClose(resp.Body)
	}

	req, err := newRequest(context.Background(), "https://API.github.com:443/x", "contents", "secret-token")
	require.NoError(t, err)
	resp, err := at.RoundTrip(req)
	require.NoError(t, err)
	httpbody.DrainAndClose(resp.Body)

	require.Len(t, stub.requests, 4)
	for _, r := range stub.requests[:3] {

		require.Empty(t, r.Header.Get("Authorization"), r.URL.String())
	}
	require.Equal(t, "Bearer secret-token", stub.requests[3].Header.Get("Authorization"))
}

// rate limit 이 아닌 403 은 바디를 소비하지 않고 넘겨야 분류기가 too_large 같은 원인을 읽을 수 있다.
func TestDo_PassesNonRateLimit403BodyThrough(t *testing.T) {

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		resp := jsonResp(http.StatusForbidden, map[string]string{"message": "Resource not accessible by integration"})
		resp.Header.Set("X-RateLimit-Remaining", "4000")

		return resp, nil
	}

	hc := newAPIClient(&http.Client{Transport: stub}, DefaultBaseURL(), "ua", NewTokenGate(nil), time.Minute)

	req, err := newRequest(context.Background(), "https://api.github.com/x", "contents", "tok")
	require.NoError(t, err)

	resp, err := hc.do(req)
	require.NoError(t, err)
	defer httpbody.DrainAndClose(resp.Body)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.True(t, strings.Contains(string(body), "Resource not accessible"))
}

// 하나의 분류기가 상태 코드를 확정적 거절과 일시적 실패로 나눈다.
func TestResponseError_Classifies(t *testing.T) {

	for _, tc := range []struct {
		status   int
		body     any
		denied   bool
		notFound bool
		// temporary 다시 시도하면 결과가 달라질 수 있는 실패(apierr.IsTemporary).
		temporary bool
		contains  string
	}{
		{status: http.StatusUnauthorized, denied: true, contains: "401 unauthorized"},
		{status: http.StatusForbidden, denied: true, contains: "403 forbidden"},
		{status: http.StatusNotFound, denied: true, notFound: true, contains: "404 not found"},
		{status: http.StatusBadRequest, denied: true, contains: "400 unexpected"},
		{status: http.StatusUnprocessableEntity, denied: true, contains: "422 unexpected"},
		{status: http.StatusRequestTimeout, temporary: true, contains: "408 Request Timeout"},
		{status: http.StatusBadGateway, temporary: true, contains: "502 Bad Gateway"},
	} {
		t.Run(strconv.Itoa(tc.status)+"/"+tc.contains, func(t *testing.T) {

			err := responseError(jsonResp(tc.status, tc.body))
			require.ErrorContains(t, err, tc.contains)
			_, denied := errors.AsType[*AccessDeniedError](err)
			require.Equal(t, tc.denied, denied)
			require.Equal(t, tc.notFound, errors.Is(err, errNotFound))
			require.Equal(t, tc.temporary, apierr.IsTemporary(err))
		})
	}
}

// 토큰 지문 하나에서 캐시 키와 메트릭 라벨이 나온다. 라벨 형식은 이전과 같아야 한다(대시보드 호환). 토큰 없는
// 요청은 없으므로(tokenFromSecret 이 빈 토큰을 거절한다) 라벨은 언제나 지문의 앞 32비트다.
func TestTokenFingerprint(t *testing.T) {

	for _, token := range []string{"tok", ""} {

		sum := sha256.Sum256([]byte(token))
		require.Equal(t, hex.EncodeToString(sum[:4]), fingerprintOf(token).label())
	}
	require.NotEqual(t, fingerprintOf("a").scopedKey("x"), fingerprintOf("b").scopedKey("x"))
	require.NotContains(t, fingerprintOf("tok").scopedKey("x"), "tok")
	require.Equal(t, fingerprintOf("tok"), fingerprintOf("tok"))
}

// too_large 는 파일 내용을 받는 요청에서만 의미가 있다. 접근 프로브의 403 은 바디에 too_large 가 있어도 접근 거부다.
func TestAccessChecker_TooLargeBodyOnProbe_IsAccessDenied(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusForbidden, map[string]any{"errors": []map[string]string{{"code": "too_large"}}}), nil
	}

	c := NewAccessChecker(AccessOptions{HTTPClient: &http.Client{Transport: stub}})

	err := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
	require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
	require.NotErrorIs(t, err, errTooLarge)
}

// 같은 호스트로의 리다이렉트는 대소문자와 기본 포트가 달라도 토큰을 유지한다.
func TestAPIClient_KeepsTokenOnSameHostRedirect_IgnoringDefaultPortAndCase(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/v3/orgs/acme/repos" {

			resp := jsonResp(http.StatusMovedPermanently, nil)
			resp.Header.Set("Location", "https://GHE.corp/api/v3/organizations/1/repos")

			return resp, nil
		}

		return jsonResp(http.StatusOK, []any{}), nil
	}

	c := NewAccessChecker(AccessOptions{BaseURL: mustURL(t, "https://ghe.corp:443/api/v3"),
		HTTPClient: &http.Client{Transport: stub}})

	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "secret-token")))
	require.Len(t, stub.requests, 2)
	require.Equal(t, "Bearer secret-token", stub.requests[1].Header.Get("Authorization"))
}

// 다른 origin(같은 호스트의 http, 다른 호스트)으로 가는 리다이렉트는 따라가지 않는다. 토큰을 떼더라도 그 응답
// 본문이 GitHub 의 응답인 것처럼 쓰이기 때문이다. 따라가지 않은 3xx 는 확정적인 거절이다.
func TestAPIClient_DoesNotFollowRedirectToAnotherOrigin(t *testing.T) {

	targets := map[string]string{
		"scheme downgrade": "http://ghe.corp/api/v3/orgs/acme/repos",
		"another host":     "https://elsewhere.example/api/v3/orgs/acme/repos",
		"another port":     "https://ghe.corp:8443/api/v3/orgs/acme/repos",
	}
	for name, location := range targets {
		t.Run(name, func(t *testing.T) {

			stub := &stubRT{t: t}
			stub.handler = func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "ghe.corp" && r.URL.Scheme == "https" {

					resp := jsonResp(http.StatusMovedPermanently, nil)
					resp.Header.Set("Location", location)

					return resp, nil
				}

				return jsonResp(http.StatusOK, []any{}), nil
			}

			c := NewAccessChecker(AccessOptions{BaseURL: mustURL(t, "https://ghe.corp/api/v3"),
				HTTPClient: &http.Client{Transport: stub}})

			err := checkErr(c.CheckAccess(context.Background(), "github.com/acme", "secret-token"))
			require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
			require.NotContains(t, err.Error(), "elsewhere", "the redirect target leaked into the message")
			// 접근 확인은 조직 프로브가 거절되면 사용자 프로브를 보낸다. 어느 요청도 리다이렉트 대상으로 가지 않는다.
			require.NotEmpty(t, stub.requests)
			for _, r := range stub.requests {

				require.Equal(t, "https://ghe.corp", r.URL.Scheme+"://"+r.URL.Host, "followed a redirect to %s", location)
			}
		})
	}
}

// 같은 origin 안에서 끝나지 않는 리다이렉트(루프)는 redirect.MaxRequests 번 보낸 뒤 멈춘다. 다른 origin 으로 가는
// 리다이렉트와 원인이 다르므로 "같은 origin 만 따라간다"는 이유로 보고하지 않는다.
func TestAPIClient_RedirectLoopHasItsOwnReason(t *testing.T) {

	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()

	c := NewAccessChecker(AccessOptions{BaseURL: mustURL(t, srv.URL), HTTPClient: srv.Client()})

	err := checkErr(c.CheckAccess(context.Background(), "github.com/acme", "tok"))
	require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
	require.Contains(t, err.Error(), "redirect loop")
	require.NotContains(t, err.Error(), "only redirects within the GitHub API origin")
	require.Equal(t, redirect.MaxRequests, hits,
		"the org probe stops after MaxRequests requests; a redirect loop says nothing about the owner kind, so the user "+
			"probe is not sent")
}

// 성공 응답의 바디도 끝까지 읽고 닫아야 HTTP/1.1 커넥션을 다시 쓴다. 조직 저장소 목록(per_page=1) 응답은 6KB 를
// 넘는다. 오류 바디를 들여다보는 한도(4KiB)로 버리면 성공한 프로브마다 커넥션(GHES 면 TLS 연결)을 새로 맺는다.
func TestAccessChecker_ReusesConnectionAfterLargeSuccessBody(t *testing.T) {

	repo := map[string]string{"description": strings.Repeat("x", 6500)}
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]any{repo})
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {

			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	c := NewAccessChecker(AccessOptions{BaseURL: mustURL(t, srv.URL), HTTPClient: srv.Client()})
	for _, owner := range []string{"github.com/acme", "github.com/other"} {

		require.NoError(t, checkErr(c.CheckAccess(context.Background(), owner, "tok")))
	}
	require.Equal(t, int32(1), conns.Load())
}

// httpbody.DrainAndClose 는 성공 응답 크기의 바디를 끝까지 읽고 닫는다. Go 1.27 의 Transport 는 닫을 때 스스로 남은 바디를
// 읽지만 go.mod 가 허용하는 Go 1.26 은 그러지 않는다.
func TestDrainAndClose_ReadsSuccessSizedBodyToEOF(t *testing.T) {

	body := &countingBody{Reader: strings.NewReader(strings.Repeat("x", 6500))}
	httpbody.DrainAndClose(body)
	require.True(t, body.closed)
	require.Equal(t, 6500, body.read)
}

type countingBody struct {
	io.Reader
	read   int
	closed bool
}

func (b *countingBody) Read(p []byte) (int, error) {

	n, err := b.Reader.Read(p)
	b.read += n

	return n, err
}

func (b *countingBody) Close() error {

	b.closed = true

	return nil
}

// 다른 origin 의 응답 본문은 values 로 쓰이지 않는다. https 에서 http 로 내려간 뒤 경로 위의 공격자가 돌려준
// 내용이 ConfigMap/Secret 에 들어가는 경우다.
func TestFetcher_IgnoresBodyBehindCrossOriginRedirect(t *testing.T) {

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "https" {

			resp := jsonResp(http.StatusMovedPermanently, nil)
			resp.Header.Set("Location", "http://ghe.corp"+r.URL.RequestURI())

			return resp, nil
		}

		return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(),
			Encoding: "base64", Content: b64WithNewline("injected: true"),
			SHA: "sha", Path: contentsPath(r)}), nil
	}

	f := NewFetcher(Options{BaseURL: mustURL(t, "https://ghe.corp/api/v3"), HTTPClient: &http.Client{Transport: stub}})

	values, _, err := f.Fetch(context.Background(), mustContentRef(t, ContentSpec{
		Organization: "github.com/acme", Repository: "repo", Path: "values.yaml", Ref: "main",
	}), "secret-token")
	require.Error(t, err)
	require.Empty(t, values)
	require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
	require.Len(t, stub.requests, 1)
}

// 요청 수 메트릭은 논리적인 요청 하나당 한 번, 최종 상태 코드로 센다. 따라간 리다이렉트는 세지 않는다.
func TestDo_CountsOneRequestPerCall_NotPerRedirectHop(t *testing.T) {

	const kind = "test-redirect-count"

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/old" {

			resp := jsonResp(http.StatusMovedPermanently, nil)
			resp.Header.Set("Location", "https://api.github.com/new")

			return resp, nil
		}

		return jsonResp(http.StatusOK, nil), nil
	}

	hc := newAPIClient(&http.Client{Transport: stub}, DefaultBaseURL(), "ua", NewTokenGate(nil), time.Minute)
	ok, moved := requestsSince(kind, "200"), requestsSince(kind, "301")

	req, err := newRequest(context.Background(), "https://api.github.com/old", kind, "tok")
	require.NoError(t, err)

	resp, err := hc.do(req)
	require.NoError(t, err)
	httpbody.DrainAndClose(resp.Body)

	require.Len(t, stub.requests, 2)
	require.Equal(t, 1.0, ok())
	require.Equal(t, 0.0, moved())
}

// rate limit 으로 거절된 응답도 한 번 센다. 게이트가 보내지 않고 거절한 요청은 세지 않는다.
func TestDo_CountsRateLimitedResponseOnce_NotGateRefusals(t *testing.T) {

	const kind = "test-ratelimit-count"

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		resp := jsonResp(http.StatusForbidden, nil)
		resp.Header.Set("X-RateLimit-Remaining", "0")
		resp.Header.Set("X-RateLimit-Reset", strconv.FormatInt(now.Add(time.Minute).Unix(), 10))

		return resp, nil
	}

	hc := newAPIClient(&http.Client{Transport: stub}, DefaultBaseURL(), "ua",
		NewTokenGate(func() time.Time { return now }), time.Minute)
	limited := requestsSince(kind, "403")

	for range 2 {

		req, err := newRequest(context.Background(), "https://api.github.com/x", kind, "tok")
		require.NoError(t, err)

		_, err = hc.do(req)
		_, limited := errors.AsType[*RateLimitError](err)
		require.True(t, limited)
	}

	require.Len(t, stub.requests, 1)
	require.Equal(t, 1.0, limited())
}

// requestsSince 지금부터 센 요청 수를 돌려주는 함수. 지표는 프로세스 전역이라 -count 로 반복하면 이전 실행의
// 값이 남아 있으므로 차이로 본다.
func requestsSince(kind, code string) func() float64 {

	c := ovmetrics.RequestsTotal.WithLabelValues(kind, code)
	start := counterValue(c)

	return func() float64 { return counterValue(c) - start }
}

func counterValue(c prometheus.Counter) float64 {

	var m dto.Metric
	_ = c.Write(&m)

	return m.GetCounter().GetValue()
}

// 성공 응답이 maxResponseBytes 를 넘으면 끝까지 읽지 않고 실패한다. GitHub 의 정상 응답일 수 없는 크기다.
func TestFetcher_RejectsOversizedResponse(t *testing.T) {

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusOK, contentResp{URL: r.URL.String(),
			Encoding: "base64", Content: strings.Repeat("A", maxResponseBytes),
			SHA: "sha", Path: contentsPath(r)}), nil
	}

	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})
	_, _, err := f.Fetch(context.Background(), mustContentRef(t, ContentSpec{
		Organization: "github.com/acme", Repository: "repo", Path: "values.yaml",
	}), "tok")
	require.ErrorIs(t, err, errResponseTooLarge)
	require.False(t, apierr.IsTemporary(err), "the same response gives the same result")
}

// Fetcher 와 AccessChecker 는 같은 apiClient.url 로 주소를 만든다. GHES 의 경로 접두사는 남기고 끝의 / 는 한 번만 붙는다.
func TestAPIClient_URL(t *testing.T) {

	for base, want := range map[string]string{
		"https://api.github.com":        "https://api.github.com/orgs/acme/repos",
		"https://ghe.corp/api/v3":       "https://ghe.corp/api/v3/orgs/acme/repos",
		"https://ghe.corp:8443/api/v3/": "https://ghe.corp:8443/api/v3/orgs/acme/repos",
	} {
		api := apiClientOptions{BaseURL: mustURL(t, base)}.build()
		require.Equal(t, want, api.url("/orgs/acme/repos"), base)
	}
}

// 응답의 Request 는 http.Client 가 보낸 요청이다. Transport 가 채우지 않아도, 토큰을 붙인 사본을 적어도 그렇다.
// 304 가 어느 요청의 답인지(answersCondition)를 이것으로 판단한다.
func TestAuthTransport_ResponseRequestIsTheClientRequest(t *testing.T) {

	cases := []struct {
		name   string
		filled bool // 아래 Transport 가 resp.Request 를 토큰을 붙인 사본으로 채운다
	}{
		{name: "left empty"},
		{name: "filled with the outgoing copy", filled: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			stub := &stubRT{t: t}
			stub.handler = func(r *http.Request) (*http.Response, error) {

				resp := jsonResp(http.StatusOK, nil)
				if tc.filled {

					resp.Request = r
				}

				return resp, nil
			}
			at := &authTransport{origin: "https://api.github.com", userAgent: "ua", next: stub}

			req, err := newRequest(context.Background(), "https://api.github.com/x", "contents", "secret-token")
			require.NoError(t, err)

			resp, err := at.RoundTrip(req)
			require.NoError(t, err)
			httpbody.DrainAndClose(resp.Body)

			require.Same(t, req, resp.Request)
			require.Empty(t, resp.Request.Header.Get("Authorization"), "the token stays in the outgoing copy")
		})
	}
}
