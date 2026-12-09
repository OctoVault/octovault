package github

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
)

// checkErr 접근 검증 결과에서 오류만 본다.
func checkErr(_ AccessResult, err error) error {
	return err
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {

	return f(r)
}

func newTestChecker(t *testing.T, stub *stubRT, now *time.Time) *AccessChecker {
	t.Helper()

	return NewAccessChecker(AccessOptions{
		BaseURL:    DefaultBaseURL(),
		HTTPClient: &http.Client{Timeout: 5 * time.Second, Transport: stub},
		TTL:        10 * time.Minute,
		TokenGate:  NewTokenGate(func() time.Time { return *now }),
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
		require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "tok")))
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

	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "tok")))
	require.Len(t, stub.requests, 1)

	now = now.Add(11 * time.Minute)
	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "tok")))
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

	require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "bad")))
	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "good")),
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

	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/eugene", "tok")))
	require.Equal(t, 2, len(stub.requests), "첫 검증은 org 프로브 실패 후 user 프로브로 폴백한다")

	now = now.Add(11 * time.Minute)
	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/eugene", "tok")))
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

	err := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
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

	require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "tok")))
	require.Len(t, stub.requests, 1)

	// 리셋 전에는 다시 찔러보지 않는다
	now = now.Add(5 * time.Minute)
	require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "tok")))
	require.Len(t, stub.requests, 1, "리셋 전에는 프로브를 재시도하지 않아야 한다")

	// 리셋 후에는 다시 시도한다
	now = now.Add(5 * time.Minute)
	require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "tok")))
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
		BaseURL:     DefaultBaseURL(),
		HTTPClient:  &http.Client{Timeout: 5 * time.Second, Transport: stub},
		TTL:         10 * time.Minute,
		NegativeTTL: 5 * time.Minute,
		TokenGate:   NewTokenGate(func() time.Time { return now }),
	})

	require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/nope", "tok")))
	before := len(stub.requests)

	now = now.Add(2 * time.Minute)
	require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/nope", "tok")))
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

	require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/", "tok")))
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

	first := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
	retryAfter, limited := RetryAfterFor(first)
	require.True(t, limited)
	require.Equal(t, 9*time.Minute, retryAfter)

	now = now.Add(5 * time.Minute)
	cached := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
	require.Len(t, stub.requests, 1, "리셋 전에는 캐시에서 돌려줘야 한다")

	retryAfter, limited = RetryAfterFor(cached)
	require.True(t, limited)
	require.Equal(t, 4*time.Minute, retryAfter, "캐시 적중 시 남은 시간으로 다시 계산해야 한다")

	// 캐시된 에러를 고쳐 쓰지 않아야 한다. 처음 받은 에러는 그대로다.
	retryAfter, _ = RetryAfterFor(first)
	require.Equal(t, 9*time.Minute, retryAfter)
}

// 네트워크 오류, 타임아웃, 5xx 같은 일시적 실패는 접근 거부가 아니다. check-failure TTL 동안만 캐시하고
// 그 뒤에는 다시 프로브해 회복을 확인한다. 조직 프로브가 일시적으로 실패하면 사용자 프로브로 넘어가지 않는다.
func TestAccessChecker_TransientFailure_CachedBrieflyNotDenied(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		failure func() (*http.Response, error)
	}{
		{name: "5xx", failure: func() (*http.Response, error) { return jsonResp(http.StatusBadGateway, nil), nil }},
		{name: "408", failure: func() (*http.Response, error) { return jsonResp(http.StatusRequestTimeout, nil), nil }},
		{name: "network error",
			failure: func() (*http.Response, error) { return nil, errors.New("connection reset by peer") }},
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

			err := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
			require.Error(t, err)
			require.NotErrorAs(t, err, new(*AccessDeniedError), "일시적 실패를 접근 거부로 분류하면 안 된다")

			_, limited := RetryAfterFor(err)
			require.False(t, limited)

			te, ok := errors.AsType[*AccessCheckError](err)
			require.True(t, ok, "got %v", err)
			require.Equal(t, DefaultAccessCheckFailureTTL, te.RetryAfter)
			require.Len(t, stub.requests, 1, "조직 프로브가 일시적으로 실패하면 사용자 프로브를 보내지 않는다")

			// check-failure TTL 안에서는 같은 결과를 공유하고, 남은 시간으로 RetryAfter 를 다시 계산한다.
			failing = false
			now = now.Add(20 * time.Second)

			err = checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
			te, ok = errors.AsType[*AccessCheckError](err)
			require.True(t, ok, "got %v", err)
			require.Equal(t, DefaultAccessCheckFailureTTL-20*time.Second, te.RetryAfter)
			require.Len(t, stub.requests, 1)

			// 기간이 지나면 다시 프로브해 회복을 확인한다.
			now = now.Add(DefaultAccessCheckFailureTTL)
			require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "tok")))
			require.Len(t, stub.requests, 2)
		})
	}
}

// 401, 403(rate limit 아님), 404, 그리고 408 을 뺀 나머지 4xx 와 따라가지 않은 3xx 는 확정적 거절이다.
// 다시 보내도 결과가 같으므로 일시적 실패처럼 짧은 주기로 재시도하지 않는다.
func TestAccessChecker_DefinitiveDenials(t *testing.T) {
	ctx := context.Background()

	statuses := []int{
		http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound,
		http.StatusBadRequest, http.StatusGone, http.StatusUnprocessableEntity,
		http.StatusUnavailableForLegalReasons, http.StatusNotModified,
	}

	for _, status := range statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			stub := &stubRT{t: t}
			stub.handler = func(r *http.Request) (*http.Response, error) {

				return jsonResp(status, nil), nil
			}

			c := newTestChecker(t, stub, &now)

			err := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
			require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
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

	err := checkErr(c.CheckAccess(ctx, "github.com/someone", "tok"))
	require.Error(t, err)
	require.NotErrorAs(t, err, new(*AccessDeniedError))
	require.Len(t, stub.requests, 2)

	require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/someone", "tok")))
	require.Len(t, stub.requests, 2, "check-failure TTL 안에서는 다시 프로브하지 않는다")

	now = now.Add(DefaultAccessCheckFailureTTL)
	require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/someone", "tok")))
	require.Len(t, stub.requests, 4, "check-failure TTL 이 지나면 다시 프로브한다")
}

// 시도마다 다른 IP 로 접속해 원본 에러가 달라져도 status 에 쓰는 요약은 같아야 한다.
func TestAccessChecker_TransientSummary_IsStable(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	addrs := []string{"140.82.112.6:443", "140.82.121.4:443"}
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		addr := addrs[(len(stub.requests)-1)%len(addrs)]

		ip := net.ParseIP(strings.Split(addr, ":")[0])
		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: ip, Port: 443},
			Err: errors.New("connection refused")}
	}

	c := newTestChecker(t, stub, &now)

	summaries := make([]string, 0, 2)
	for range 2 {

		err := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
		te, ok := errors.AsType[*AccessCheckError](err)
		require.True(t, ok, "got %v", err)
		require.Contains(t, apierr.Detail(err), "140.82.", "원본 에러는 로그용으로 남아야 한다")
		require.NotContains(t, err.Error(), "140.82.", "status 로 가는 문구에는 주소가 없다")
		summaries = append(summaries, te.Summary())

		now = now.Add(DefaultAccessCheckFailureTTL)
	}

	require.Len(t, stub.requests, 2)
	require.Equal(t, summaries[0], summaries[1])
	require.Equal(t, `cannot verify organization "acme": network error`, summaries[0])
}

// 캐시가 빈 키를 동시에 검증하면 프로브는 한 번만 나간다.
func TestAccessChecker_ConcurrentChecks_ShareOneProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()

		now := time.Unix(1_700_000_000, 0)
		release := make(chan struct{})
		var calls atomic.Int32

		c := NewAccessChecker(AccessOptions{
			BaseURL: DefaultBaseURL(),
			HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {

				calls.Add(1)
				<-release

				return jsonResp(http.StatusBadGateway, nil), nil
			})},
			TokenGate: NewTokenGate(func() time.Time { return now }),
		})

		const callers = 8
		errs := make(chan error, callers)
		for range callers {
			go func() {

				errs <- checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
			}()
		}

		// 모든 호출자가 멈출 때까지(프로브 안에서 막혔거나 그 프로브에 합류했다) 기다린다. 시간을 재지 않으므로
		// 늦게 시작한 호출자를 놓치지 않는다.
		synctest.Wait()
		require.Equal(t, int32(1), calls.Load())
		close(release)

		for range callers {

			err := <-errs
			_, ok := errors.AsType[*AccessCheckError](err)
			require.True(t, ok, "got %v", err)
		}

		require.Equal(t, int32(1), calls.Load())
	})
}

// 개인 계정으로 기억된 owner 의 사용자 프로브가 거절되면 조직 프로브를 보내고, 사용자 프로브는 다시 보내지 않는다.
func TestAccessChecker_PreferUser_Denied_DoesNotRepeatUserProbe(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	revoked := false

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if !revoked && strings.Contains(r.URL.Path, "/users/eugene/repos") {

			return jsonResp(http.StatusOK, []any{}), nil
		}

		return jsonResp(http.StatusNotFound, nil), nil
	}

	c := newTestChecker(t, stub, &now)

	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/eugene", "tok")))
	require.Len(t, stub.requests, 2)

	now = now.Add(11 * time.Minute)
	revoked = true

	err := checkErr(c.CheckAccess(ctx, "github.com/eugene", "tok"))
	require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
	require.Len(t, stub.requests, 4, "사용자 프로브와 조직 프로브를 한 번씩만 보낸다")
	require.Contains(t, stub.requests[2].URL.Path, "/users/eugene/repos")
	require.Contains(t, stub.requests[3].URL.Path, "/orgs/eugene/repos")
}

// 조직 프로브의 401, 403 은 owner 의 종류와 무관한 거절이다. 사용자 프로브로 넘어가지 않는다. /users/{org}/repos 는
// 조직 이름에도 공개 저장소 목록을 200 으로 돌려주므로, 넘어가면 SAML SSO 를 승인하지 않은 토큰이 Accessible 로
// 보이고 owner 를 개인 계정으로 기억해 다음 검증부터 조직 프로브를 하지 않는다.
func TestAccessChecker_OrgDenial_DoesNotFallBackToUserProbe(t *testing.T) {
	ctx := context.Background()

	sso := func() *http.Response {
		resp := jsonResp(http.StatusForbidden, map[string]string{
			"message": "Resource protected by organization SAML enforcement."})
		resp.Header.Set("X-GitHub-SSO", "required; url=https://github.com/orgs/acme/sso?authorization_request=x")

		return resp
	}

	cases := []struct {
		name    string
		org     func() *http.Response
		message string
	}{
		{name: "SAML SSO not authorized", org: sso, message: "enforces SAML SSO"},
		{name: "403", org: func() *http.Response { return jsonResp(http.StatusForbidden, nil) },
			message: "403 forbidden: token lacks access"},
		{name: "401", org: func() *http.Response { return jsonResp(http.StatusUnauthorized, nil) }, message: "401"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			stub := &stubRT{t: t}
			stub.handler = func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Path, "/orgs/") {

					return tc.org(), nil
				}

				return jsonResp(http.StatusOK, []any{}), nil
			}

			c := newTestChecker(t, stub, &now)

			err := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
			require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
			require.Contains(t, err.Error(), tc.message)
			require.NotContains(t, err.Error(), "url=", "the per-request authorization URL is not a status message")
			require.Len(t, stub.requests, 1, "the user probe is not sent")

			// 거절이 만료된 뒤에도 조직 프로브부터 다시 묻는다(개인 계정으로 기억하지 않았다).
			now = now.Add(DefaultAccessNegativeTTL)
			require.Error(t, checkErr(c.CheckAccess(ctx, "github.com/acme", "tok")))
			require.Len(t, stub.requests, 2)
			require.Contains(t, stub.requests[1].URL.Path, "/orgs/acme/repos")
		})
	}
}

// 개인 계정으로 기억된 owner 의 사용자 프로브가 403 이면 조직 프로브로 넘어가지 않는다. 404 만 owner 의 종류가
// 바뀌었을 수 있다는 뜻이다.
func TestAccessChecker_PreferUser_Forbidden_DoesNotProbeOrg(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	forbidden := false
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/orgs/") {

			return jsonResp(http.StatusNotFound, nil), nil
		}
		if forbidden {

			return jsonResp(http.StatusForbidden, nil), nil
		}

		return jsonResp(http.StatusOK, []any{}), nil
	}

	c := newTestChecker(t, stub, &now)
	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/someone", "tok")))
	require.Len(t, stub.requests, 2)

	now = now.Add(11 * time.Minute)
	forbidden = true

	err := checkErr(c.CheckAccess(ctx, "github.com/someone", "tok"))
	require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
	require.Len(t, stub.requests, 3, "only the user probe is sent")
	require.Contains(t, stub.requests[2].URL.Path, "/users/someone/repos")
}

// 설정을 고쳐야 풀리는 전송 실패(인증서를 검증할 수 없음)는 접근 거부가 아니고 일시적이지도 않은 검증 실패다.
// 사용자 프로브로 넘어가지 않고, CheckFailureTTL 동안만 캐시해 고친 뒤 곧 회복한다.
func TestAccessChecker_UnverifiableCertificate_IsPermanentCheckFailure(t *testing.T) {
	ctx := context.Background()

	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode([]any{})
	}))
	t.Cleanup(srv.Close)

	now := time.Unix(1_700_000_000, 0)
	c := NewAccessChecker(AccessOptions{
		BaseURL:    mustURL(t, srv.URL),
		HTTPClient: &http.Client{}, // 테스트 서버의 CA 를 신뢰하지 않는다
		TokenGate:  NewTokenGate(func() time.Time { return now }),
	})

	err := checkErr(c.CheckAccess(ctx, "github.com/acme", "tok"))
	ce, ok := errors.AsType[*AccessCheckError](err)
	require.True(t, ok, "got %v", err)
	require.False(t, ce.Temporary)
	require.False(t, apierr.IsTemporary(err))
	require.NotErrorAs(t, err, new(*AccessDeniedError))
	require.Equal(t, "cannot verify organization \"acme\": "+apierr.MsgTLSVerification, ce.Summary())
	require.Equal(t, DefaultAccessCheckFailureTTL, ce.RetryAfter)
	require.Zero(t, hits.Load(), "no request reached the handler")
}

// "." 로 시작하는 owner 는 프로브 URL 에서 경로 세그먼트로 해석되므로 요청 없이 거절한다.
func TestAccessChecker_RejectsDotOwner(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusOK, []any{}), nil
	}

	c := newTestChecker(t, stub, &now)

	for _, org := range []string{"github.com/.", "github.com/..", "github.com/.hidden"} {

		require.Error(t, checkErr(c.CheckAccess(ctx, org, "tok")), org)
	}

	require.Empty(t, stub.requests)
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

	require.NoError(t, checkErr(c.CheckAccess(ctx, "github.com/eugene", "tok")))
	require.Len(t, stub.requests, 2)

	now = now.Add(11 * time.Minute)
	limitedNow = true

	err := checkErr(c.CheckAccess(ctx, "github.com/eugene", "tok"))
	_, limited := RetryAfterFor(err)
	require.True(t, limited)
	require.Len(t, stub.requests, 3, "사용자 프로브가 rate limit 이면 조직 프로브를 보내지 않아야 한다")
	require.Contains(t, stub.requests[2].URL.Path, "/users/eugene/repos")
}

// owner 에 "/" 가 있으면 다른 엔드포인트를 가리킬 수 있으므로 요청을 보내지 않고 거부한다.
func TestAccessChecker_RejectsOwnerWithSlash(t *testing.T) {
	ctx := context.Background()

	now := time.Unix(1_700_000_000, 0)
	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {

		return jsonResp(http.StatusOK, []any{}), nil
	}

	c := newTestChecker(t, stub, &now)

	require.ErrorIs(t, checkErr(c.CheckAccess(ctx, "github.com/acme/x", "tok")), ErrInvalidReference)
	require.Empty(t, stub.requests)
}
