package github

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Fetcher 와 AccessChecker 가 RateLimitGate 를 공유하면, 한쪽이 받은 rate limit 을 다른 쪽도 지켜
// 리셋 전에는 같은 토큰으로 요청을 보내지 않는다. 다른 토큰은 막지 않는다.
func TestRateLimitGate_SharedBetweenFetcherAndChecker(t *testing.T) {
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

	gate := NewRateLimitGate(clock)
	hc := &http.Client{Transport: stub}

	f := NewFetcher(Options{HTTPClient: hc, Now: clock, RateLimitGate: gate})
	c := NewAccessChecker(AccessOptions{HTTPClient: hc, Now: clock, RateLimitGate: gate})

	_, _, _, err := f.Fetch(ctx, "github.com/acme", "repo", "values.yaml", "", "limited")
	_, limited := AsRateLimitError(err)
	require.True(t, limited)
	require.Len(t, stub.requests, 1)

	now = now.Add(4 * time.Minute)

	err = c.Check(ctx, "github.com/acme", "limited")
	retryAfter, limited := RetryAfterFor(err)
	require.True(t, limited)
	require.Equal(t, 6*time.Minute, retryAfter, "RetryAfter 는 남은 시간이어야 한다")
	require.Len(t, stub.requests, 1, "검증기도 리셋 전에는 요청을 보내지 않아야 한다")

	require.NoError(t, c.Check(ctx, "github.com/acme", "other"))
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

	require.NoError(t, c.Check(ctx, "github.com/acme", "tok"))
	require.Same(t, stub, hc.Transport, "호출자의 Transport 를 갈아끼우면 안 된다")

	require.Len(t, stub.requests, 1)
	got := stub.requests[0]
	require.Equal(t, "Bearer tok", got.Header.Get("Authorization"))
	require.Equal(t, "application/vnd.github+json", got.Header.Get("Accept"))
	require.Equal(t, "ua-test", got.Header.Get("User-Agent"))
}

// 다른 호스트로 리다이렉트되면 토큰을 보내지 않는다. 체인은 리다이렉트된 요청에도 다시 불리므로
// http.Client 가 헤더를 떼는 것만으로는 막히지 않는다.
func TestAPIClient_DoesNotSendTokenToOtherHosts(t *testing.T) {
	ctx := context.Background()

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.github.com" {

			resp := jsonResp(http.StatusFound, nil)
			resp.Header.Set("Location", "https://elsewhere.example/repos")

			return resp, nil
		}

		return jsonResp(http.StatusOK, []any{}), nil
	}

	c := NewAccessChecker(AccessOptions{HTTPClient: &http.Client{Transport: stub}})

	require.NoError(t, c.Check(ctx, "github.com/acme", "secret-token"))
	require.Len(t, stub.requests, 2)
	require.Equal(t, "Bearer secret-token", stub.requests[0].Header.Get("Authorization"))
	require.Empty(t, stub.requests[1].Header.Get("Authorization"))
}

// rate limit 이 아닌 403 은 바디를 소비하지 않고 넘겨야 분류기가 too_large 같은 원인을 읽을 수 있다.
func TestGateTransport_PassesNonRateLimit403BodyThrough(t *testing.T) {

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		resp := jsonResp(http.StatusForbidden, map[string]string{"message": "Resource not accessible by integration"})
		resp.Header.Set("X-RateLimit-Remaining", "4000")

		return resp, nil
	}

	hc := newAPIClient(&http.Client{Transport: stub}, "https://api.github.com", "ua", NewRateLimitGate(nil))

	req, err := newRequest(context.Background(), "https://api.github.com/x", "contents", "tok")
	require.NoError(t, err)

	resp, err := do(hc, req)
	require.NoError(t, err)
	defer drainAndClose(resp)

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
		contains string
	}{
		{status: http.StatusUnauthorized, denied: true, contains: "401 unauthorized"},
		{status: http.StatusForbidden, denied: true, contains: "403 forbidden"},
		{status: http.StatusForbidden, body: map[string]any{"errors": []map[string]string{{"code": "too_large"}}}, contains: "larger than 1MB"},
		{status: http.StatusNotFound, denied: true, notFound: true, contains: "404 not found"},
		{status: http.StatusBadGateway, contains: "502 unexpected"},
	} {
		t.Run(strconv.Itoa(tc.status)+"/"+tc.contains, func(t *testing.T) {

			err := responseError(jsonResp(tc.status, tc.body))
			require.ErrorContains(t, err, tc.contains)
			require.Equal(t, tc.denied, IsAccessDenied(err))
			require.Equal(t, tc.notFound, errors.Is(err, errNotFound))
		})
	}
}

// 토큰 지문 하나에서 캐시 키와 메트릭 라벨이 나온다. 라벨 형식은 이전과 같아야 한다(대시보드 호환).
func TestTokenFingerprint(t *testing.T) {

	require.Equal(t, "anonymous", fingerprintOf("").label())
	require.Equal(t, "anonymous", fingerprintOf("  ").label())
	sum := sha256.Sum256([]byte("tok"))
	require.Equal(t, hex.EncodeToString(sum[:4]), fingerprintOf("tok").label())
	require.NotEqual(t, fingerprintOf("a").scopedKey("x"), fingerprintOf("b").scopedKey("x"))
	require.NotContains(t, fingerprintOf("tok").scopedKey("x"), "tok")
	require.Equal(t, fingerprintOf("tok"), fingerprintOf("tok"))
}
