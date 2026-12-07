package github

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newTestChecker(t *testing.T, stub *stubRT, now *time.Time) *AccessChecker {
	t.Helper()

	return NewAccessChecker(AccessOptions{
		BaseURL:    "https://api.github.com",
		HTTPClient: &http.Client{Timeout: 5 * time.Second, Transport: stub},
		TTL:        10 * time.Minute,
		Now:        func() time.Time { return *now },
	})
}

// TTL 안에서는 몇 번 호출하든 GitHub 요청이 1회만 나가야 한다.
// 이게 fan-out 이 rate limit 을 소모하지 않게 하는 핵심이다.
func TestAccessChecker_CachesSuccessWithinTTL(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/orgs/acme/repos") {

			return jsonResp(http.StatusOK, []any{}), nil
		}

		return jsonResp(http.StatusNotFound, nil), nil
	}

	c := newTestChecker(t, stub, &now)

	for range 5 {
		require.NoError(t, c.Check(ctx, "github.com/acme", "tok"))
	}

	require.Len(t, stub.requests, 1, "TTL 안에서는 프로브가 1회만 나가야 한다")
}

// TTL 이 지나면 다시 프로브한다.
func TestAccessChecker_ReprobesAfterTTL(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusOK, []any{}), nil
	}

	c := newTestChecker(t, stub, &now)

	require.NoError(t, c.Check(ctx, "github.com/acme", "tok"))
	require.Len(t, stub.requests, 1)

	now = now.Add(11 * time.Minute)
	require.NoError(t, c.Check(ctx, "github.com/acme", "tok"))
	require.Len(t, stub.requests, 2)
}

// 토큰이 바뀌면 캐시 키가 바뀌므로 TTL 을 기다리지 않고 즉시 재검증된다.
// 잘못된 토큰을 고친 사용자가 TTL 만큼 기다리지 않아도 되게 하는 성질이다.
func TestAccessChecker_TokenChangeInvalidatesCache(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") == "Bearer good" {

			return jsonResp(http.StatusOK, []any{}), nil
		}

		return jsonResp(http.StatusUnauthorized, nil), nil
	}

	c := newTestChecker(t, stub, &now)

	require.Error(t, c.Check(ctx, "github.com/acme", "bad"))
	require.NoError(t, c.Check(ctx, "github.com/acme", "good"),
		"토큰을 고치면 TTL 을 기다리지 않고 재검증돼야 한다")
}

// 개인 계정이면 org 프로브가 404 → user 프로브로 폴백하고,
// 그 사실을 기억해서 다음 재검증에서는 요청 1개만 쓴다.
func TestAccessChecker_RemembersUserAccountToSaveARequest(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/users/eugene/repos") {

			return jsonResp(http.StatusOK, []any{}), nil
		}

		return jsonResp(http.StatusNotFound, nil), nil
	}

	c := newTestChecker(t, stub, &now)

	require.NoError(t, c.Check(ctx, "github.com/eugene", "tok"))
	require.Equal(t, 2, len(stub.requests), "첫 검증은 org 프로브 실패 후 user 프로브로 폴백한다")

	now = now.Add(11 * time.Minute)
	require.NoError(t, c.Check(ctx, "github.com/eugene", "tok"))
	require.Equal(t, 3, len(stub.requests), "두 번째 검증은 user 프로브만 써야 한다")
	require.Contains(t, stub.requests[2].URL.Path, "/users/eugene/repos")
}

// rate limit 이면 user 프로브 폴백을 시도하지 않는다. 같은 이유로 거절되고 한도만 더 쓴다.
func TestAccessChecker_RateLimit_SkipsUserFallback(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	reset := now.Add(9 * time.Minute)

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		resp := jsonResp(http.StatusForbidden, map[string]string{"message": "API rate limit exceeded"})
		resp.Header.Set("X-RateLimit-Remaining", "0")
		resp.Header.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))

		return resp, nil
	}

	c := newTestChecker(t, stub, &now)

	err := c.Check(ctx, "github.com/acme", "tok")
	require.Error(t, err)
	require.Len(t, stub.requests, 1, "rate limit 이면 폴백 프로브를 보내지 않아야 한다")

	retryAfter, limited := RetryAfterFor(err)
	require.True(t, limited)
	require.Equal(t, 9*time.Minute, retryAfter)
}

// rate limit 결과는 리셋 시각까지 캐시해 재시도를 막는다.
func TestAccessChecker_CachesRateLimitUntilReset(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	reset := now.Add(9 * time.Minute)

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		resp := jsonResp(http.StatusForbidden, nil)
		resp.Header.Set("X-RateLimit-Remaining", "0")
		resp.Header.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))

		return resp, nil
	}

	c := newTestChecker(t, stub, &now)

	require.Error(t, c.Check(ctx, "github.com/acme", "tok"))
	require.Len(t, stub.requests, 1)

	// 리셋 전에는 다시 찔러보지 않는다
	now = now.Add(5 * time.Minute)
	require.Error(t, c.Check(ctx, "github.com/acme", "tok"))
	require.Len(t, stub.requests, 1, "리셋 전에는 프로브를 재시도하지 않아야 한다")

	// 리셋 후에는 다시 시도한다
	now = now.Add(5 * time.Minute)
	require.Error(t, c.Check(ctx, "github.com/acme", "tok"))
	require.Greater(t, len(stub.requests), 1)
}

// 실패도 캐시한다. 잘못된 토큰이 매 reconcile 마다 API 를 낭비하지 않게 한다.
func TestAccessChecker_CachesFailureWithinNegativeTTL(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusNotFound, nil), nil
	}

	c := NewAccessChecker(AccessOptions{
		BaseURL:     "https://api.github.com",
		HTTPClient:  &http.Client{Timeout: 5 * time.Second, Transport: stub},
		TTL:         10 * time.Minute,
		NegativeTTL: 5 * time.Minute,
		Now:         func() time.Time { return now },
	})

	require.Error(t, c.Check(ctx, "github.com/nope", "tok"))
	before := len(stub.requests)

	now = now.Add(2 * time.Minute)
	require.Error(t, c.Check(ctx, "github.com/nope", "tok"))
	require.Equal(t, before, len(stub.requests), "negative TTL 안에서는 재프로브하지 않아야 한다")
}

func TestAccessChecker_RejectsEmptyOwner(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		t.Fatal("요청이 발생해서는 안 된다")
		return nil, nil
	}

	c := newTestChecker(t, stub, &now)

	require.Error(t, c.Check(ctx, "github.com/", "tok"))
	require.Empty(t, stub.requests)
}

// 클래식 PAT 의 X-OAuth-Scopes 에 "repo" 가 없으면 public 저장소로 제한된다고 알려야 한다.
// 헤더가 없으면(fine-grained PAT, GitHub App) 판단하지 않는다.
func TestAccessChecker_ReportsPublicOnlyScope(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		scopes  []string // nil = 헤더 없음
		limited bool
	}{
		{name: "repo scope", scopes: []string{"read:org, repo"}, limited: false},
		{name: "public_repo only", scopes: []string{"public_repo, read:org"}, limited: true},
		{name: "empty header (unknown token type)", scopes: []string{""}, limited: false},
		{name: "fine-grained (no header)", scopes: nil, limited: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			stub := &stubRT{t: t}
			stub.handler = func(r *http.Request) (*http.Response, error) {

				resp := jsonResp(http.StatusOK, []any{})
				for _, v := range tc.scopes {
					resp.Header.Add("X-OAuth-Scopes", v)
				}

				return resp, nil
			}

			c := newTestChecker(t, stub, &now)

			res, err := c.CheckAccess(ctx, "github.com/acme", "tok")
			require.NoError(t, err)
			require.Equal(t, tc.limited, res.LimitedToPublic)

			// 캐시 적중에서도 같은 결과를 돌려줘야 한다.
			cached, err := c.CheckAccess(ctx, "github.com/acme", "tok")
			require.NoError(t, err)
			require.Equal(t, tc.limited, cached.LimitedToPublic)
			require.Len(t, stub.requests, 1)
		})
	}
}

// 개인 계정(조직 프로브 404, 사용자 프로브 200)에서도 public 전용 토큰을 감지하고, 캐시 적중에서도 유지해야 한다.
func TestAccessChecker_PersonalAccount_ReportsPublicOnlyScope(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/orgs/") {

			return jsonResp(http.StatusNotFound, nil), nil
		}

		resp := jsonResp(http.StatusOK, []any{})
		resp.Header.Set("X-OAuth-Scopes", "public_repo, gist")

		return resp, nil
	}

	c := newTestChecker(t, stub, &now)

	res, err := c.CheckAccess(ctx, "github.com/someone", "tok")
	require.NoError(t, err)
	require.True(t, res.LimitedToPublic)
	require.Len(t, stub.requests, 2, "org probe, then user probe")

	now = now.Add(11 * time.Minute)
	res, err = c.CheckAccess(ctx, "github.com/someone", "tok")
	require.NoError(t, err)
	require.True(t, res.LimitedToPublic)
	require.Len(t, stub.requests, 3, "a known personal account goes straight to the user probe")
}

// 캐시된 rate limit 은 RetryAfter 를 지금 기준으로 다시 계산해야 한다. 처음 값을 그대로 주면
// 호출자가 리셋 시각을 넘겨서까지 기다린다.
func TestAccessChecker_CachedRateLimit_RecomputesRetryAfter(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	reset := now.Add(9 * time.Minute)

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		resp := jsonResp(http.StatusForbidden, nil)
		resp.Header.Set("X-RateLimit-Remaining", "0")
		resp.Header.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))

		return resp, nil
	}

	c := newTestChecker(t, stub, &now)

	first := c.Check(ctx, "github.com/acme", "tok")
	retryAfter, limited := RetryAfterFor(first)
	require.True(t, limited)
	require.Equal(t, 9*time.Minute, retryAfter)

	now = now.Add(5 * time.Minute)
	cached := c.Check(ctx, "github.com/acme", "tok")
	require.Len(t, stub.requests, 1, "리셋 전에는 캐시에서 돌려줘야 한다")

	retryAfter, limited = RetryAfterFor(cached)
	require.True(t, limited)
	require.Equal(t, 4*time.Minute, retryAfter, "캐시 적중 시 남은 시간으로 다시 계산해야 한다")

	// 캐시된 에러를 고쳐 쓰지 않아야 한다. 처음 받은 에러는 그대로다.
	retryAfter, _ = RetryAfterFor(first)
	require.Equal(t, 9*time.Minute, retryAfter)
}

// 네트워크 오류, 타임아웃, 5xx 같은 일시적 실패는 접근 거부가 아니며 캐시하지 않는다.
func TestAccessChecker_TransientFailure_NotCachedNorDenied(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		failure func() (*http.Response, error)
	}{
		{name: "5xx", failure: func() (*http.Response, error) { return jsonResp(http.StatusBadGateway, nil), nil }},
		{name: "network error", failure: func() (*http.Response, error) { return nil, errors.New("connection reset by peer") }},
		{name: "deadline", failure: func() (*http.Response, error) { return nil, context.DeadlineExceeded }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			failing := true

			stub := &stubRT{t: t}
			stub.handler = func(r *http.Request) (*http.Response, error) {
				if failing {

					return tc.failure()
				}

				return jsonResp(http.StatusOK, []any{}), nil
			}

			c := newTestChecker(t, stub, &now)

			err := c.Check(ctx, "github.com/acme", "tok")
			require.Error(t, err)
			require.False(t, IsAccessDenied(err), "일시적 실패를 접근 거부로 분류하면 안 된다")

			_, limited := RetryAfterFor(err)
			require.False(t, limited)

			// 바로 다음 검증에서 다시 프로브해 회복을 확인해야 한다.
			failing = false
			require.NoError(t, c.Check(ctx, "github.com/acme", "tok"))
		})
	}
}

// 401, 403(rate limit 아님), 404 는 확정적 거절이다.
func TestAccessChecker_DefinitiveDenials(t *testing.T) {
	ctx := context.Background()

	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			stub := &stubRT{t: t}
			stub.handler = func(r *http.Request) (*http.Response, error) {

				return jsonResp(status, nil), nil
			}

			c := newTestChecker(t, stub, &now)

			err := c.Check(ctx, "github.com/acme", "tok")
			require.True(t, IsAccessDenied(err), "got %v", err)
		})
	}
}

// 조직 프로브는 거절, 사용자 프로브는 일시적 오류면 접근 거부로 확정하지 않는다.
func TestAccessChecker_MixedFailure_IsNotDenied(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/orgs/") {

			return jsonResp(http.StatusNotFound, nil), nil
		}

		return jsonResp(http.StatusServiceUnavailable, nil), nil
	}

	c := newTestChecker(t, stub, &now)

	err := c.Check(ctx, "github.com/someone", "tok")
	require.Error(t, err)
	require.False(t, IsAccessDenied(err))

	require.Error(t, c.Check(ctx, "github.com/someone", "tok"))
	require.Len(t, stub.requests, 4, "일시적 실패는 캐시하지 않으므로 다시 프로브한다")
}

// 개인 계정으로 기억된 owner 의 사용자 프로브가 rate limit 이면 조직 프로브를 보내지 않는다.
func TestAccessChecker_PreferUser_RateLimit_SkipsOrgProbe(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	reset := now.Add(30 * time.Minute)
	limitedNow := false

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if limitedNow {

			resp := jsonResp(http.StatusForbidden, nil)
			resp.Header.Set("X-RateLimit-Remaining", "0")
			resp.Header.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))

			return resp, nil
		}

		if strings.Contains(r.URL.Path, "/users/eugene/repos") {

			return jsonResp(http.StatusOK, []any{}), nil
		}

		return jsonResp(http.StatusNotFound, nil), nil
	}

	c := newTestChecker(t, stub, &now)

	require.NoError(t, c.Check(ctx, "github.com/eugene", "tok"))
	require.Len(t, stub.requests, 2)

	now = now.Add(11 * time.Minute)
	limitedNow = true

	err := c.Check(ctx, "github.com/eugene", "tok")
	_, limited := RetryAfterFor(err)
	require.True(t, limited)
	require.Len(t, stub.requests, 3, "사용자 프로브가 rate limit 이면 조직 프로브를 보내지 않아야 한다")
	require.Contains(t, stub.requests[2].URL.Path, "/users/eugene/repos")
}

// owner 는 경로 세그먼트 하나로 이스케이프돼야 한다. 그렇지 않으면 "/" 가 다른 엔드포인트를 가리킨다.
func TestAccessChecker_EscapesOwnerInProbeURL(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusOK, []any{}), nil
	}

	c := newTestChecker(t, stub, &now)

	require.NoError(t, c.Check(ctx, "github.com/acme/x", "tok"))
	require.Len(t, stub.requests, 1)
	require.Equal(t, "/orgs/acme%2Fx/repos", stub.requests[0].URL.EscapedPath())
}
